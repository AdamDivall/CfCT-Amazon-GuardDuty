# API Reference — AWS Service API Calls

> **Related**: [Dependencies](../architecture/dependencies.md) | [Interfaces](./interfaces.md) | [Data Models](./data-models.md) | [Program Structure](./program-structure.md)

This document catalogs every AWS API call made by the Lambda function, organized by AWS service.

---

## 1. Amazon GuardDuty

| API Call | Function | Account Context | Parameters |
|---|---|---|---|
| `list_detectors()` | `enable_guardduty_master()` | Management Account | — |
| `create_detector(Enable=True)` | `enable_guardduty_master()` | Management Account | `Enable=True` |
| `list_organization_admin_accounts()` | `enable_guardduty_master()` | Management Account | — |
| `enable_organization_admin_account()` | `enable_guardduty_master()` | Management Account | `AdminAccountId=guardduty_master_account_id` |
| `disable_organization_admin_account()` | `disable_guardduty_master()` | Management Account | `AdminAccountId=guardduty_master_account_id` |
| `list_detectors()` | `enable_guardduty_member()` | GuardDuty Master Account | — |
| `list_publishing_destinations()` | `enable_guardduty_member()` | GuardDuty Master Account | `DetectorId=detector_id` |
| `create_publishing_destination()` | `enable_guardduty_member()` | GuardDuty Master Account | `DetectorId`, `DestinationType='S3'`, `DestinationProperties`, `ClientToken` |
| `update_publishing_destination()` | `enable_guardduty_member()` | GuardDuty Master Account | `DetectorId`, `DestinationId`, `DestinationProperties` |
| `update_detector()` | `enable_guardduty_member()` | GuardDuty Master Account | `DetectorId`, `DataSources` ⚠️ (deprecated) |
| `update_organization_configuration()` | `enable_guardduty_member()` | GuardDuty Master Account | `DetectorId`, `AutoEnable=True`, `DataSources` ⚠️ (deprecated) |
| `create_members()` | `enable_guardduty_member()` | GuardDuty Master Account | `DetectorId`, `AccountDetails` (batched 50) |
| `update_member_detectors()` | `enable_guardduty_member()` | GuardDuty Master Account | `DetectorId`, `AccountIds` (batched 50), `DataSources` ⚠️ (deprecated) |
| `list_detectors()` | `disable_guardduty_member()` | Each Member Account | — |
| `delete_detector()` | `disable_guardduty_member()` | Each Member Account | `DetectorId` |

**Total GuardDuty API calls**: 15 distinct calls

---

## 2. AWS STS (Security Token Service)

| API Call | Function | Account Context | Parameters |
|---|---|---|---|
| `assume_role()` | `assume_role()` | Management Account | `RoleArn=arn:aws:iam::{account_id}:role/{role}`, `RoleSessionName='EnableGuardDuty'` |
| `get_caller_identity()` | `create_s3_destination()` | Log Archive Account | — |

**Invocation Contexts for assume_role**:
- `lambda_handler()` → GuardDuty Master Account (once at start)
- `create_s3_destination()` → Log Archive Account
- `disable_guardduty_member()` → Each Member Account (per account per region)

---

## 3. Amazon S3

| API Call | Function | Account Context | Parameters |
|---|---|---|---|
| `create_bucket()` | `create_s3_destination()` | Log Archive Account | `Bucket`, optional `CreateBucketConfiguration.LocationConstraint` |
| `put_bucket_policy()` | `create_s3_destination()` | Log Archive Account | `Bucket`, `Policy` (JSON string) |
| `put_bucket_encryption()` | `create_s3_destination()` | Log Archive Account | `Bucket`, `ServerSideEncryptionConfiguration` (SSE-KMS) |
| `put_bucket_versioning()` | `create_s3_destination()` | Log Archive Account | `Bucket`, `VersioningConfiguration`, `ExpectedBucketOwner` |
| `put_bucket_logging()` | `create_s3_destination()` | Log Archive Account | `Bucket`, `BucketLoggingStatus`, `ExpectedBucketOwner` |

**Total S3 API calls**: 5 distinct calls

---

## 4. AWS KMS (Key Management Service)

| API Call | Function | Account Context | Parameters |
|---|---|---|---|
| `describe_key()` | `create_kms_key()` | GuardDuty Master Account | `KeyId='alias/ControlTowerGuardduty'` |
| `create_key()` | `create_kms_key()` | GuardDuty Master Account | `Policy` (JSON string), `Description` |
| `create_alias()` | `create_kms_key()` | GuardDuty Master Account | `AliasName='alias/ControlTowerGuardduty'`, `TargetKeyId` |
| `enable_key_rotation()` | `create_kms_key()` | GuardDuty Master Account | `KeyId` |

**Total KMS API calls**: 4 distinct calls

---

## 5. AWS Organizations

| API Call | Function | Account Context | Parameters |
|---|---|---|---|
| `list_accounts()` | `get_all_accounts()` | Management Account | Paginated with `NextToken` |

**Total Organizations API calls**: 1 distinct call (paginated)

---

## 6. AWS CloudFormation

| API Call | Function | Account Context | Parameters |
|---|---|---|---|
| `list_stack_instances()` | `get_control_tower_regions()` | Management Account | `StackSetName='AWSControlTowerBP-BASELINE-CLOUDWATCH'` |

**Total CloudFormation API calls**: 1 distinct call

---

## 7. boto3 Session/Client Creation

| Creation | Function | Region | Account Context |
|---|---|---|---|
| `boto3.Session()` | `lambda_handler()` | Default | Management Account — for `get_available_regions()` |
| `boto3.client('cloudformation')` | `get_control_tower_regions()` | Default | Management Account |
| `boto3.client('sts')` | `assume_role()` | Default | Management Account |
| `boto3.client('organizations')` | `get_all_accounts()` | Default | Management Account |
| `boto3.client('guardduty', region_name=region)` | `enable_guardduty_master()` | Per-region | Management Account |
| `boto3.client('guardduty')` | `disable_guardduty_master()` | Default | Management Account |
| `session.client('sts')` | `create_s3_destination()` | Default | Log Archive Account |
| `session.client('s3')` | `create_s3_destination()` | Default | Log Archive Account |
| `session.client('kms', region_name=region)` | `create_kms_key()` | Per-region | GuardDuty Master Account |
| `session.client('guardduty', region_name=region)` | `enable_guardduty_member()` | Per-region | GuardDuty Master Account |
| `session.client('guardduty', region_name=region)` | `disable_guardduty_member()` | Per-region | GuardDuty Master Account |
| `session.client('guardduty', region_name=region)` | `disable_guardduty_member()` | Per-region | Each Member Account |

---

## API Call Summary

| Service | Distinct API Calls | Total Invocations (per execution) |
|---|---|---|
| GuardDuty | 15 | Variable (depends on regions × accounts) |
| STS | 2 | Variable (1 + 1 + N accounts on disable) |
| S3 | 5 | 5 (once per execution) |
| KMS | 4 | Up to 4 (once per execution, idempotent) |
| Organizations | 1 | 1+ (paginated) |
| CloudFormation | 1 | 1 |
| **Total** | **28** | — |
