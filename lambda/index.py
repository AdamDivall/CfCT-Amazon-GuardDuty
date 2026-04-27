import boto3
import json
import logging
import os
from typing import Any

import cfnresponse
from botocore.config import Config
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# Retry configuration for AWS API calls — adaptive mode handles throttling
# with exponential backoff automatically
BOTO_CONFIG = Config(
    retries={
        'max_attempts': 5,
        'mode': 'adaptive'
    }
)

# Lambda Environment Variables
guardduty_master_account_id: str = os.environ['GUARDDUTY_MASTER_ACCOUNT_ID']
log_archive_account_id: str = os.environ['LOG_ARCHIVE_ACCOUNT_ID']
role_to_assume: str = os.environ['ROLE_TO_ASSUME']
fallback_regions: list[str] = [
    r.strip() for r in os.environ.get('FALLBACK_REGIONS', 'us-east-1,eu-west-2').split(',')
    if r.strip()
]


def get_partition() -> str:
    """Resolve the current AWS partition dynamically from STS caller identity."""
    sts_client = boto3.client('sts', config=BOTO_CONFIG)
    return sts_client.get_caller_identity()['Arn'].split(':')[1]


def _enable_guardduty_workflow(
    guardduty_master_account_session: boto3.Session,
    guardduty_regions: list[str],
    control_tower_regions: list[str],
    accounts: list[dict[str, Any]],
) -> None:
    """Shared enablement workflow used by both CloudFormation and EventBridge paths."""
    publishing_destination = create_s3_destination(guardduty_master_account_session)

    for region in control_tower_regions:
        if region in guardduty_regions:
            skipregion = enable_guardduty_master(region)
            if skipregion:
                continue
            enable_guardduty_member(
                guardduty_master_account_session, region, publishing_destination, accounts
            )


def lambda_handler(event: dict[str, Any], context: Any) -> None:
    """Main Lambda entry point for CloudFormation Custom Resource and EventBridge invocations."""
    guardduty_regions = boto3.Session().get_available_regions('guardduty')
    control_tower_regions = get_control_tower_regions()
    guardduty_master_account_session = assume_role(guardduty_master_account_id, role_to_assume)
    accounts = get_all_accounts()

    if 'RequestType' in event:
        if event['RequestType'] in ('Create', 'Update'):
            try:
                _enable_guardduty_workflow(
                    guardduty_master_account_session, guardduty_regions,
                    control_tower_regions, accounts,
                )
            except ClientError as e:
                logger.exception("Failed during GuardDuty enablement")
                cfnresponse.send(event, context, cfnresponse.FAILED, e.response)
                return

        elif event['RequestType'] == 'Delete':
            try:
                for region in control_tower_regions:
                    if region in guardduty_regions:
                        disable_guardduty_member(guardduty_master_account_session, region, accounts)
                disable_guardduty_master()
            except ClientError as e:
                logger.exception("Failed during GuardDuty disablement")
                cfnresponse.send(event, context, cfnresponse.FAILED, e.response)
                return

        cfnresponse.send(event, context, cfnresponse.SUCCESS, {})

    else:
        logger.info("Invoked by Amazon EventBridge Rule")
        _enable_guardduty_workflow(
            guardduty_master_account_session, guardduty_regions,
            control_tower_regions, accounts,
        )


def get_control_tower_regions() -> list[str]:
    """
    Finds the AWS Control Tower governed regions by identifying the AWS Regions
    used within the AWS CloudFormation StackSets deployed by AWS Control Tower.
    Paginates through all stack instances to handle large deployments.
    """
    cloudformation_client = boto3.client('cloudformation', config=BOTO_CONFIG)
    control_tower_regions: set[str] = set()
    try:
        paginator = cloudformation_client.get_paginator('list_stack_instances')
        for page in paginator.paginate(StackSetName="AWSControlTowerBP-BASELINE-CLOUDWATCH"):
            for stack in page['Summaries']:
                control_tower_regions.add(stack['Region'])
    except ClientError as e:
        logger.warning("Control Tower StackSet not found: %s", e)
        control_tower_regions = set(fallback_regions)
    logger.info("Control Tower Regions: %s", list(control_tower_regions))
    return list(control_tower_regions)


def assume_role(aws_account_id: str, role_to_assume: str) -> boto3.Session:
    """
    Assumes the provided role in the specified AWS Account and returns a boto3 Session.
    Uses dynamic partition resolution for multi-partition support.
    """
    partition = get_partition()
    sts_client = boto3.client('sts', config=BOTO_CONFIG)
    response = sts_client.assume_role(
        RoleArn=f'arn:{partition}:iam::{aws_account_id}:role/{role_to_assume}',
        RoleSessionName='EnableGuardDuty'
    )
    sts_session = boto3.Session(
        aws_access_key_id=response['Credentials']['AccessKeyId'],
        aws_secret_access_key=response['Credentials']['SecretAccessKey'],
        aws_session_token=response['Credentials']['SessionToken']
    )
    logger.info("Assumed session for Account ID: %s", aws_account_id)
    return sts_session


def get_all_accounts() -> list[dict[str, Any]]:
    """
    Get all Accounts within the AWS Organization that have a Status of 'ACTIVE'.
    Uses paginator for reliable iteration.
    """
    org_client = boto3.client('organizations', config=BOTO_CONFIG)
    active_accounts: list[dict[str, Any]] = []
    paginator = org_client.get_paginator('list_accounts')
    for page in paginator.paginate():
        for account in page['Accounts']:
            if account['Status'] == 'ACTIVE':
                active_accounts.append(account)
    return active_accounts


def create_s3_destination(sts_session: boto3.Session) -> dict[str, str]:
    """
    Create the S3 Bucket for the Amazon GuardDuty Publishing Destination in the
    Control Tower Log Archive Account. Configures KMS encryption, bucket policy
    with confused deputy protections, versioning, and access logging.
    """
    partition = get_partition()
    log_archive_account_session = assume_role(log_archive_account_id, role_to_assume)
    sts_client = log_archive_account_session.client('sts', config=BOTO_CONFIG)
    s3_client = log_archive_account_session.client('s3', config=BOTO_CONFIG)
    region_session = boto3.session.Session()
    aws_account_id = sts_client.get_caller_identity()
    bucket_region = region_session.region_name
    bucket_name = f"guardduty-{aws_account_id['Account']}-{bucket_region}"
    access_logging_bucket_name = f"aws-controltower-s3-access-logs-{aws_account_id['Account']}-{bucket_region}"
    kms_key_arn = ""

    try:
        kms_key_arn = create_kms_key(sts_session, bucket_region)
        logger.info("Creating Amazon S3 Bucket to be used as the Amazon GuardDuty Publishing Destination.")
        if bucket_region == 'us-east-1':
            s3_client.create_bucket(Bucket=bucket_name)
        else:
            s3_client.create_bucket(
                Bucket=bucket_name,
                CreateBucketConfiguration={
                    'LocationConstraint': bucket_region
                }
            )
    except ClientError as e:
        if e.response['Error']['Code'] == 'BucketAlreadyOwnedByYou':
            logger.info("Amazon S3 Bucket %s already exists.", bucket_name)
            if not kms_key_arn:
                kms_key_arn = create_kms_key(sts_session, bucket_region)
        else:
            raise

    # Block all public access to the bucket
    s3_client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            'BlockPublicAcls': True,
            'IgnorePublicAcls': True,
            'BlockPublicPolicy': True,
            'RestrictPublicBuckets': True
        }
    )

    bucket_policy = {
        'Version': '2012-10-17',
        'Statement': [
            {
                'Sid': 'AWSBucketPermissionsCheck',
                'Effect': 'Allow',
                'Principal': {
                    'Service': 'guardduty.amazonaws.com'
                },
                'Action': [
                    's3:GetBucketAcl',
                    's3:ListBucket',
                    's3:GetBucketLocation'
                ],
                'Resource': f'arn:{partition}:s3:::{bucket_name}',
                'Condition': {
                    'StringEquals': {
                        'aws:SourceAccount': guardduty_master_account_id
                    }
                }
            },
            {
                'Sid': 'AWSBucketDelivery',
                'Effect': 'Allow',
                'Principal': {
                    'Service': 'guardduty.amazonaws.com'
                },
                'Action': 's3:PutObject',
                'Resource': f'arn:{partition}:s3:::{bucket_name}/*',
                'Condition': {
                    'StringEquals': {
                        'aws:SourceAccount': guardduty_master_account_id
                    }
                }
            },
            {
                'Sid': 'DenyUnencryptedObjectUploads',
                'Effect': 'Deny',
                'Principal': {
                    'Service': 'guardduty.amazonaws.com'
                },
                'Action': 's3:PutObject',
                'Resource': f'arn:{partition}:s3:::{bucket_name}/*',
                'Condition': {
                    'StringNotEquals': {
                        's3:x-amz-server-side-encryption': 'aws:kms'
                    }
                }
            },
            {
                'Sid': 'DenyIncorrectEncryptionHeader',
                'Effect': 'Deny',
                'Principal': {
                    'Service': 'guardduty.amazonaws.com'
                },
                'Action': 's3:PutObject',
                'Resource': f'arn:{partition}:s3:::{bucket_name}/*',
                'Condition': {
                    'StringNotEquals': {
                        's3:x-amz-server-side-encryption-aws-kms-key-id': kms_key_arn
                    }
                }
            },
            {
                'Sid': 'DenyNonHTTPSAccess',
                'Effect': 'Deny',
                'Principal': '*',
                'Action': 's3:*',
                'Resource': f'arn:{partition}:s3:::{bucket_name}/*',
                'Condition': {
                    'Bool': {
                        'aws:SecureTransport': 'false'
                    }
                }
            }
        ]
    }
    s3_client.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(bucket_policy))
    s3_client.put_bucket_encryption(
        Bucket=bucket_name,
        ServerSideEncryptionConfiguration={
            'Rules': [
                {
                    'ApplyServerSideEncryptionByDefault': {
                        'SSEAlgorithm': 'aws:kms',
                        'KMSMasterKeyID': kms_key_arn
                    }
                },
            ]
        }
    )
    s3_client.put_bucket_versioning(
        Bucket=bucket_name,
        VersioningConfiguration={
            'Status': 'Enabled'
        },
        ExpectedBucketOwner=aws_account_id['Account']
    )
    s3_client.put_bucket_logging(
        Bucket=bucket_name,
        BucketLoggingStatus={
            'LoggingEnabled': {
                'TargetBucket': access_logging_bucket_name,
                'TargetPrefix': 'guardduty-logs'
            }
        },
        ExpectedBucketOwner=aws_account_id['Account']
    )
    return {
        'DestinationArn': f'arn:{partition}:s3:::{bucket_name}',
        'KmsKeyArn': kms_key_arn
    }


def create_kms_key(session: boto3.Session, region: str) -> str:
    """
    Create or retrieve the AWS KMS Key for the GuardDuty Publishing Destination.
    Uses dynamic partition resolution for multi-partition support.
    """
    partition = get_partition()
    kms_client = session.client('kms', region_name=region, config=BOTO_CONFIG)
    key_alias = 'alias/ControlTowerGuardduty'

    try:
        key_response = kms_client.describe_key(KeyId=key_alias)
        logger.info("Found an existing AWS KMS Key with the Alias: %s", key_alias)
        return key_response['KeyMetadata']['Arn']
    except kms_client.exceptions.NotFoundException:
        logger.info("Creating a new AWS KMS Key with the Alias %s", key_alias)
        key_policy = {
            'Version': '2012-10-17',
            'Id': 'auto-controltower-guardduty',
            'Statement': [
                {
                    'Sid': 'Enable IAM User Permissions',
                    'Effect': 'Allow',
                    'Principal': {
                        'AWS': f'arn:{partition}:iam::{guardduty_master_account_id}:root'
                    },
                    'Action': 'kms:*',
                    'Resource': '*'
                },
                {
                    'Sid': 'Allow access for Key Administrators',
                    'Effect': 'Allow',
                    'Principal': {
                        'AWS': f'arn:{partition}:iam::{guardduty_master_account_id}:role/AWSControlTowerExecution'
                    },
                    'Action': [
                        'kms:Create*',
                        'kms:Describe*',
                        'kms:Enable*',
                        'kms:List*',
                        'kms:Put*',
                        'kms:Update*',
                        'kms:Revoke*',
                        'kms:Disable*',
                        'kms:Get*',
                        'kms:Delete*',
                        'kms:TagResource',
                        'kms:UntagResource',
                        'kms:ScheduleKeyDeletion',
                        'kms:CancelKeyDeletion'
                    ],
                    'Resource': '*'
                },
                {
                    'Sid': 'Allow use of the key',
                    'Effect': 'Allow',
                    'Principal': {
                        'Service': 'guardduty.amazonaws.com'
                    },
                    'Action': [
                        'kms:Encrypt',
                        'kms:Decrypt',
                        'kms:ReEncrypt*',
                        'kms:GenerateDataKey*',
                        'kms:DescribeKey'
                    ],
                    'Resource': '*'
                },
                {
                    'Sid': 'Allow attachment of persistent resources',
                    'Effect': 'Allow',
                    'Principal': {
                        'Service': 'guardduty.amazonaws.com'
                    },
                    'Action': [
                        'kms:CreateGrant',
                        'kms:ListGrants',
                        'kms:RevokeGrant'
                    ],
                    'Resource': '*',
                    'Condition': {
                        'Bool': {
                            'kms:GrantIsForAWSResource': 'true'
                        }
                    }
                }
            ]
        }
        key_result = kms_client.create_key(
            Policy=json.dumps(key_policy),
            Description='The Encryption Key to Encrypt/Decrypt Amazon GuardDuty findings'
        )
        kms_client.create_alias(
            AliasName=key_alias,
            TargetKeyId=key_result['KeyMetadata']['KeyId']
        )
        kms_client.enable_key_rotation(
            KeyId=key_result['KeyMetadata']['KeyId']
        )
        return key_result['KeyMetadata']['Arn']


def enable_guardduty_master(region: str) -> bool:
    """
    Enable the Amazon GuardDuty Delegated Admin Account from the
    AWS Control Tower Management Account.
    """
    guardduty_client = boto3.client('guardduty', region_name=region, config=BOTO_CONFIG)
    skipregion = False
    try:
        detectors = guardduty_client.list_detectors()
        delegated_admin = guardduty_client.list_organization_admin_accounts()
        if len(detectors['DetectorIds']) > 0:
            logger.info(
                "Amazon GuardDuty already enabled in Management Account in region %s.", region
            )
        else:
            guardduty_client.create_detector(Enable=True)
            logger.info(
                "Created Amazon GuardDuty Detector in Management Account in region %s.", region
            )
    except ClientError as e:
        skipregion = True
        logger.exception("Error enabling GuardDuty detector in region %s", region)
    try:
        if skipregion:
            return skipregion
        elif (
            delegated_admin['AdminAccounts']
            and delegated_admin['AdminAccounts'][0]['AdminAccountId'] == guardduty_master_account_id
        ):
            logger.info(
                "Account ID: %s is the Delegated Admin for Amazon GuardDuty.",
                guardduty_master_account_id,
            )
        else:
            logger.info(
                "Delegating Admin for Amazon GuardDuty to Account ID: %s.",
                guardduty_master_account_id,
            )
            guardduty_client.enable_organization_admin_account(
                AdminAccountId=guardduty_master_account_id
            )
        return skipregion
    except ClientError as e:
        logger.exception("Error delegating GuardDuty admin in region %s", region)
        return True


def enable_guardduty_member(
    guardduty_master_account_session: boto3.Session,
    region: str,
    destination_properties: dict[str, str],
    accounts: list[dict[str, Any]],
) -> None:
    """
    Configure Amazon GuardDuty with a Publishing Destination, enroll member accounts,
    and enable protection features using the modern Features API (replacing deprecated DataSources).
    """
    delegated_admin_client = guardduty_master_account_session.client('guardduty', region_name=region, config=BOTO_CONFIG)
    try:
        detector_ids = delegated_admin_client.list_detectors()
    except ClientError as ex:
        logger.exception("Unable to list Amazon GuardDuty Detectors in region %s", region)
        return
    detector_id = detector_ids['DetectorIds'][0]

    # Configure publishing destination
    publishing_destinations = delegated_admin_client.list_publishing_destinations(
        DetectorId=detector_id
    )
    try:
        if not publishing_destinations['Destinations']:
            delegated_admin_client.create_publishing_destination(
                DetectorId=detector_id,
                DestinationType='S3',
                DestinationProperties=destination_properties,
                ClientToken=detector_id
            )
            logger.info("Created the Amazon GuardDuty Publishing Destination for region %s.", region)
        else:
            delegated_admin_client.update_publishing_destination(
                DetectorId=detector_id,
                DestinationId=publishing_destinations['Destinations'][0]['DestinationId'],
                DestinationProperties=destination_properties
            )
            logger.info("Updated the Amazon GuardDuty Publishing Destination for region %s.", region)
    except ClientError as e:
        logger.exception("Error configuring GuardDuty Publishing Destination in region %s", region)

    # Update detector with modern Features API (replaces deprecated DataSources)
    guardduty_features = [
        {'Name': 'S3_DATA_EVENTS', 'Status': 'ENABLED'},
        {'Name': 'EKS_AUDIT_LOGS', 'Status': 'ENABLED'},
        {'Name': 'EBS_MALWARE_PROTECTION', 'Status': 'ENABLED'},
        {'Name': 'RDS_LOGIN_EVENTS', 'Status': 'ENABLED'},
        {'Name': 'LAMBDA_NETWORK_LOGS', 'Status': 'ENABLED'},
        {'Name': 'RUNTIME_MONITORING', 'Status': 'ENABLED'},
    ]
    delegated_admin_client.update_detector(
        DetectorId=detector_id,
        Features=guardduty_features
    )

    # Update organization configuration with modern Features API
    org_features = [
        {'Name': 'S3_DATA_EVENTS', 'AutoEnable': 'NEW'},
        {'Name': 'EKS_AUDIT_LOGS', 'AutoEnable': 'NEW'},
        {'Name': 'EBS_MALWARE_PROTECTION', 'AutoEnable': 'NEW'},
        {'Name': 'RDS_LOGIN_EVENTS', 'AutoEnable': 'NEW'},
        {'Name': 'LAMBDA_NETWORK_LOGS', 'AutoEnable': 'NEW'},
        {'Name': 'RUNTIME_MONITORING', 'AutoEnable': 'NEW'},
    ]
    delegated_admin_client.update_organization_configuration(
        DetectorId=detector_id,
        AutoEnableOrganizationMembers='NEW',
        Features=org_features
    )
    logger.info(
        "Updated Organization Configuration to AutoEnable all GuardDuty protection features in region %s.",
        region,
    )

    # Enroll member accounts
    details: list[dict[str, str]] = []
    all_account_ids: list[str] = []
    for account in accounts:
        if account['Id'] != guardduty_master_account_id:
            details.append({
                'AccountId': account['Id'],
                'Email': account['Email']
            })
            all_account_ids.append(account['Id'])

    try:
        for batch in chunks(details, 50):
            unprocessed_accounts = delegated_admin_client.create_members(
                DetectorId=detector_id,
                AccountDetails=batch  # Fixed: was passing full list instead of batch
            )['UnprocessedAccounts']
            if len(unprocessed_accounts) > 0:
                logger.warning("Unprocessed accounts during member creation: %s", unprocessed_accounts)

        for id_batch in chunks(all_account_ids, 50):
            try:
                s3_unprocessed = delegated_admin_client.update_member_detectors(
                    DetectorId=detector_id,
                    AccountIds=id_batch,
                    Features=guardduty_features
                )['UnprocessedAccounts']
                logger.info(
                    "Enabled GuardDuty protection features for Account ID(s): %s in %s.",
                    id_batch, region,
                )
                if len(s3_unprocessed) > 0:
                    logger.warning("Unprocessed accounts during feature update: %s", s3_unprocessed)
            except ClientError as e:
                logger.exception(
                    "Error configuring GuardDuty features for accounts in region %s", region
                )
    except ClientError as e:
        logger.exception("Error processing member accounts in region %s", region)


def chunks(lst: list, n: int):
    """Yield successive n-sized chunks from lst."""
    for i in range(0, len(lst), n):
        yield lst[i:i + n]


def disable_guardduty_master() -> None:
    """
    Disable the Amazon GuardDuty Delegated Admin from the Control Tower Management Account.
    Raises ClientError on failure so the caller can report FAILED to CloudFormation.
    """
    guardduty_client = boto3.client('guardduty', config=BOTO_CONFIG)
    guardduty_client.disable_organization_admin_account(
        AdminAccountId=guardduty_master_account_id
    )
    logger.info(
        "Disabled Delegated Admin for Amazon GuardDuty in Account ID: %s.",
        guardduty_master_account_id,
    )


def disable_guardduty_member(
    guardduty_master_account_session: boto3.Session,
    region: str,
    accounts: list[dict[str, Any]],
) -> None:
    """Disable Amazon GuardDuty in all ACTIVE AWS Accounts by deleting their detectors."""
    delegated_admin_client = guardduty_master_account_session.client('guardduty', region_name=region, config=BOTO_CONFIG)
    try:
        detector_ids = delegated_admin_client.list_detectors()
    except ClientError as ex:
        logger.exception("Unable to list Amazon GuardDuty Detectors in region %s", region)
        return

    for account in accounts:
        try:
            member_account_session = assume_role(account['Id'], role_to_assume)
            member_client = member_account_session.client('guardduty', region_name=region, config=BOTO_CONFIG)
            member_detector_ids = member_client.list_detectors()
            if member_detector_ids['DetectorIds']:
                member_client.delete_detector(
                    DetectorId=member_detector_ids['DetectorIds'][0]
                )
                logger.info(
                    "Disabled Amazon GuardDuty in Account ID: %s in region %s.",
                    account['Id'], region,
                )
        except ClientError as ex:
            logger.exception(
                "Error disabling GuardDuty in Account ID: %s, region %s",
                account['Id'], region,
            )
