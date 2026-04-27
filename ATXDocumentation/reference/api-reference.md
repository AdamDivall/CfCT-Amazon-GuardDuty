# API Reference — CfCT-Amazon-GuardDuty

> **Sources:** [`lambda/index.py`](../../lambda/index.py) | [`enable-guardduty.yaml`](../../enable-guardduty.yaml)

---

## 1. Lambda Entry Point

### `lambda_handler(event, context)` — Line 43

The single entry point for all invocations. Handles both CloudFormation Custom Resource events and EventBridge events.

**Parameters:**
| Parameter | Type | Description |
|---|---|---|
| `event` | `dict[str, Any]` | CloudFormation Custom Resource event or EventBridge event payload |
| `context` | `Any` | Lambda execution context (used by cfnresponse) |

**Returns:** `None`

**Invocation Sources:**
1. **CloudFormation Custom Resource** (`CustomResourceEnableGuardDuty`) — contains `RequestType` key
2. **EventBridge Rule** (`LifeCycleRuleGuardDuty`) — does NOT contain `RequestType` key

---

## 2. Internal Functions (Public API)

### `get_partition()` → `str` — Line 19
Resolves the current AWS partition (`aws`, `aws-cn`, `aws-us-gov`) dynamically from the STS caller identity ARN.

### `_enable_guardduty_workflow(...)` → `None` — Line 25
Shared enablement workflow used by both CloudFormation (Create/Update) and EventBridge paths.

| Parameter | Type | Description |
|---|---|---|
| `guardduty_master_account_session` | `boto3.Session` | Assumed session in GuardDuty master account |
| `guardduty_regions` | `list[str]` | All regions where GuardDuty is available |
| `control_tower_regions` | `list[str]` | Regions governed by Control Tower |
| `accounts` | `list[dict[str, Any]]` | Active accounts in the organization |

### `get_control_tower_regions()` → `list[str]` — Line 86
Discovers Control Tower governed regions by scanning CloudFormation StackSet `AWSControlTowerBP-BASELINE-CLOUDWATCH`. Falls back to `{'us-east-1', 'eu-west-2'}` on error.

### `assume_role(aws_account_id, role_to_assume)` → `boto3.Session` — Line 103
Assumes an IAM role in the specified account and returns a new boto3 Session with temporary credentials.

| Parameter | Type | Description |
|---|---|---|
| `aws_account_id` | `str` | Target AWS account ID |
| `role_to_assume` | `str` | IAM role name to assume |

### `get_all_accounts()` → `list[dict[str, Any]]` — Line 121
Returns all ACTIVE accounts in the AWS Organization. Uses pagination.

### `create_s3_destination(sts_session)` → `dict[str, str]` — Line 134
Creates and configures the S3 bucket for GuardDuty findings in the Log Archive Account. Returns the destination ARN and KMS key ARN.

| Parameter | Type | Description |
|---|---|---|
| `sts_session` | `boto3.Session` | Session in the GuardDuty master account |

**Returns:** `{'DestinationArn': 'arn:...:s3:::bucket-name', 'KmsKeyArn': 'arn:...:key/...'}`

### `create_kms_key(session, region)` → `str` — Line 262
Creates a new KMS key or retrieves an existing one by alias `alias/ControlTowerGuardduty`. Returns the KMS key ARN.

| Parameter | Type | Description |
|---|---|---|
| `session` | `boto3.Session` | Session in the GuardDuty master account |
| `region` | `str` | AWS region for the KMS key |

### `enable_guardduty_master(region)` → `bool` — Line 327
Enables GuardDuty detector and delegates admin in the Management Account for the specified region. Returns `True` to skip the region on error, `False` on success.

| Parameter | Type | Description |
|---|---|---|
| `region` | `str` | AWS region to enable GuardDuty in |

### `enable_guardduty_member(...)` → `None` — Line 376
Configures publishing destination, enables GuardDuty features, updates organization configuration, and enrolls member accounts in chunks of 50.

| Parameter | Type | Description |
|---|---|---|
| `guardduty_master_account_session` | `boto3.Session` | Session in the GuardDuty master account |
| `region` | `str` | AWS region |
| `destination_properties` | `dict[str, str]` | S3 destination ARN and KMS key ARN |
| `accounts` | `list[dict[str, Any]]` | Active accounts to enroll |

### `chunks(lst, n)` → `Generator` — Line 458
Utility generator that yields successive n-sized chunks from a list.

### `disable_guardduty_master()` → `None` — Line 463
Disables the GuardDuty delegated admin in the Management Account.

### `disable_guardduty_member(...)` → `None` — Line 477
Deletes GuardDuty detectors in all member accounts for the specified region.

| Parameter | Type | Description |
|---|---|---|
| `guardduty_master_account_session` | `boto3.Session` | Session in the GuardDuty master account |
| `region` | `str` | AWS region |
| `accounts` | `list[dict[str, Any]]` | Active accounts to disable |

---

## 3. CloudFormation-Defined Services

### `Custom::EnableGuardDuty` — Custom Resource
**Type:** CloudFormation Custom Resource
**Service Token:** `!GetAtt LambdaEnableGuardDuty.Arn`
**Trigger Events:** Stack Create → `RequestType: Create` | Stack Update → `RequestType: Update` | Stack Delete → `RequestType: Delete`
**Code Handler:** `lambda_handler()` at Line 43

### `AWS::Lambda::Function` — Lambda-Enable-GuardDuty
**Runtime:** Python 3.12
**Handler:** `index.lambda_handler`
**Memory:** 256 MB
**Timeout:** 600 seconds
**Architecture:** x86_64
**Code Source:** S3 (`S3SourceBucket`/`S3Key`)
**Environment Variables:** `GUARDDUTY_MASTER_ACCOUNT_ID`, `LOG_ARCHIVE_ACCOUNT_ID`, `ROLE_TO_ASSUME`

### `AWS::Events::Rule` — LifeCycleRuleGuardDuty
**Event Pattern:**
```json
{
  "source": ["aws.controltower"],
  "detail-type": ["AWS Service Event via CloudTrail"],
  "detail": {
    "eventName": ["CreateManagedAccount"]
  }
}
```
**Target:** `LambdaEnableGuardDuty` Lambda function
**Code Handler:** `lambda_handler()` at Line 43 (EventBridge path — no `RequestType`)

### `AWS::IAM::Role` — LambdaRoleEnableGuardDuty
**Trust Policy:** `lambda.amazonaws.com`
**Managed Policies:** `AWSLambdaBasicExecutionRole`
**Inline Policy:** `Enable-GuardDuty` with 7 policy statements covering STS, GuardDuty, S3, KMS, Organizations, CloudFormation
**DeletionPolicy:** Retain
**UpdateReplacePolicy:** Retain

### `AWS::Logs::LogGroup`
**Log Group Name:** `/aws/lambda/Lambda-Enable-GuardDuty`
**Retention:** 90 days

### `AWS::Lambda::Permission`
**Principal:** `events.amazonaws.com`
**Source ARN:** `LifeCycleRuleGuardDuty` rule ARN

---

## 4. AWS API Operations Used

| AWS Service | API Operation | Function | Line | Purpose |
|---|---|---|---|---|
| STS | `GetCallerIdentity` | `get_partition()` | 21 | Resolve AWS partition |
| STS | `AssumeRole` | `assume_role()` | 110 | Cross-account access |
| STS | `GetCallerIdentity` | `create_s3_destination()` | 143 | Get Log Archive account ID |
| CloudFormation | `ListStackInstances` | `get_control_tower_regions()` | 93 | Discover CT regions |
| Organizations | `ListAccounts` | `get_all_accounts()` | 126 | Enumerate org accounts |
| S3 | `CreateBucket` | `create_s3_destination()` | 152-157 | Create findings bucket |
| S3 | `PutBucketPolicy` | `create_s3_destination()` | 218 | Apply security policy |
| S3 | `PutBucketEncryption` | `create_s3_destination()` | 219 | Configure KMS encryption |
| S3 | `PutBucketVersioning` | `create_s3_destination()` | 231 | Enable versioning |
| S3 | `PutBucketLogging` | `create_s3_destination()` | 240 | Configure access logging |
| KMS | `DescribeKey` | `create_kms_key()` | 271 | Check for existing key |
| KMS | `CreateKey` | `create_kms_key()` | 313 | Create new encryption key |
| KMS | `CreateAlias` | `create_kms_key()` | 317 | Assign alias to key |
| KMS | `EnableKeyRotation` | `create_kms_key()` | 320 | Enable automatic rotation |
| GuardDuty | `ListDetectors` | `enable_guardduty_master()` | 334 | Check existing detectors |
| GuardDuty | `ListOrganizationAdminAccounts` | `enable_guardduty_master()` | 335 | Check delegated admin |
| GuardDuty | `CreateDetector` | `enable_guardduty_master()` | 341 | Create detector |
| GuardDuty | `EnableOrganizationAdminAccount` | `enable_guardduty_master()` | 361 | Delegate admin |
| GuardDuty | `ListPublishingDestinations` | `enable_guardduty_member()` | 390 | Check publishing config |
| GuardDuty | `CreatePublishingDestination` | `enable_guardduty_member()` | 393 | Set up findings export |
| GuardDuty | `UpdatePublishingDestination` | `enable_guardduty_member()` | 400 | Update findings export |
| GuardDuty | `UpdateDetector` | `enable_guardduty_member()` | 413 | Enable protection features |
| GuardDuty | `UpdateOrganizationConfiguration` | `enable_guardduty_member()` | 425 | Auto-enable for new members |
| GuardDuty | `CreateMembers` | `enable_guardduty_member()` | 441 | Enroll member accounts |
| GuardDuty | `UpdateMemberDetectors` | `enable_guardduty_member()` | 447 | Enable features per member |
| GuardDuty | `DisableOrganizationAdminAccount` | `disable_guardduty_master()` | 468 | Remove delegated admin |
| GuardDuty | `ListDetectors` | `disable_guardduty_member()` | 485 | List member detectors |
| GuardDuty | `DeleteDetector` | `disable_guardduty_member()` | 494 | Delete member detector |

---

## Related Documentation

- [Architecture Dependencies](../architecture/dependencies.md)
- [Dependency Analysis](../analysis/dependency-analysis.md)
- [Program Structure](program-structure.md)
- [Interfaces](interfaces.md)
- [Data Models](data-models.md)
