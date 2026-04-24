# Interfaces

> **Related**: [Program Structure](./program-structure.md) | [Data Models](./data-models.md) | [API Reference](./api-reference.md) | [Components](../architecture/components.md)

## 1. Python Function Signatures

### `lambda_handler(event, context)`
- **Source**: `lambda/index.py`, line 12
- **Parameters**:
  - `event` (`dict`): CloudFormation Custom Resource event or EventBridge event
  - `context` (`LambdaContext`): AWS Lambda context object
- **Returns**: `None`
- **Side Effects**: Configures/disables GuardDuty across all org accounts; sends cfnresponse

### `get_control_tower_regions()`
- **Source**: `lambda/index.py`, line 92
- **Parameters**: None
- **Returns**: `list[str]` — List of AWS region codes (e.g., `['us-east-1', 'eu-west-2']`)
- **Side Effects**: Queries CloudFormation StackSet API

### `assume_role(aws_account_id, role_to_assume)`
- **Source**: `lambda/index.py`, line 110
- **Parameters**:
  - `aws_account_id` (`str`): 12-digit AWS Account ID
  - `role_to_assume` (`str`): IAM role name to assume
- **Returns**: `boto3.Session` — Authenticated session for the target account
- **Side Effects**: Creates STS temporary credentials

### `get_all_accounts()`
- **Source**: `lambda/index.py`, line 134
- **Parameters**: None
- **Returns**: `list[dict]` — List of account dictionaries with `Id`, `Email`, `Status` keys (filtered to ACTIVE only)
- **Side Effects**: Queries AWS Organizations API (paginated)

### `create_s3_destination(sts_session)`
- **Source**: `lambda/index.py`, line 157
- **Parameters**:
  - `sts_session` (`boto3.Session`): Authenticated session for GuardDuty Master Account
- **Returns**: `dict` — `{'DestinationArn': 'arn:aws:s3:::...', 'KmsKeyArn': 'arn:aws:kms:...'}`
- **Side Effects**: Creates S3 bucket, KMS key, bucket policy, encryption, versioning, access logging

### `create_kms_key(session, region)`
- **Source**: `lambda/index.py`, line 256
- **Parameters**:
  - `session` (`boto3.Session`): Authenticated session for the GuardDuty Master Account
  - `region` (`str`): AWS region code
- **Returns**: `str` — KMS Key ARN
- **Side Effects**: Creates KMS key with alias, policy, and rotation (if not exists)

### `enable_guardduty_master(region)`
- **Source**: `lambda/index.py`, line 317
- **Parameters**:
  - `region` (`str`): AWS region code
- **Returns**: `bool` — `True` if region should be skipped, `False` otherwise
- **Side Effects**: Creates GuardDuty detector; delegates admin account

### `enable_guardduty_member(guardduty_master_account_session, region, destination_properties, accounts)`
- **Source**: `lambda/index.py`, line 355
- **Parameters**:
  - `guardduty_master_account_session` (`boto3.Session`): GuardDuty Master Account session
  - `region` (`str`): AWS region code
  - `destination_properties` (`dict`): S3/KMS publishing destination config
  - `accounts` (`list[dict]`): List of org account dictionaries
- **Returns**: `None`
- **Side Effects**: Configures publishing destination, org config, creates members, enables S3/EKS protection

### `chunks(l, n)`
- **Source**: `lambda/index.py`, line ~442
- **Parameters**:
  - `l` (`list`): List to chunk
  - `n` (`int`): Chunk size
- **Returns**: Generator yielding list slices of size `n`

### `disable_guardduty_master()`
- **Source**: `lambda/index.py`, line ~401
- **Parameters**: None
- **Returns**: `None`
- **Side Effects**: Disables GuardDuty delegated admin

### `disable_guardduty_member(guardduty_master_account_session, region, accounts)`
- **Source**: `lambda/index.py`, line ~415
- **Parameters**:
  - `guardduty_master_account_session` (`boto3.Session`): GuardDuty Master Account session
  - `region` (`str`): AWS region code
  - `accounts` (`list[dict]`): List of org account dictionaries
- **Returns**: `None`
- **Side Effects**: Deletes GuardDuty detector in each member account

---

## 2. CloudFormation Parameters Interface

| Parameter | Type | Constraints | Description |
|---|---|---|---|
| `OrganizationId` | `AWS::SSM::Parameter::Value<String>` | 12 chars, `^[o][\-][a-z0-9]{10}$` | Organization ID for IAM conditions |
| `GuardDutyMasterAccountId` | `String` | 12 digits, `^[0-9]{12}$` | Account to delegate as GuardDuty admin |
| `LogArchiveAccountId` | `String` | 12 digits, `^[0-9]{12}$` | Account for S3 findings storage |
| `S3SourceBucket` | `String` | No constraints | S3 bucket with Lambda code |
| `S3Key` | `String` | No constraints | S3 path to Lambda zip |
| `RoleToAssume` | `String` | Default: `AWSControlTowerExecution` | Cross-account IAM role |

---

## 3. Environment Variable Interface

| Variable | Set By | Used In | Purpose |
|---|---|---|---|
| `GUARDDUTY_MASTER_ACCOUNT_ID` | CloudFormation → Lambda env | Module level, `create_kms_key()`, `enable_guardduty_master()`, `disable_guardduty_master()` | GuardDuty delegated admin account |
| `LOG_ARCHIVE_ACCOUNT_ID` | CloudFormation → Lambda env | `create_s3_destination()` | Target account for S3 bucket |
| `ROLE_TO_ASSUME` | CloudFormation → Lambda env | `assume_role()` calls | Cross-account role name |

---

## 4. Event Interfaces

### CloudFormation Custom Resource Event
```json
{
  "RequestType": "Create|Update|Delete",
  "ServiceToken": "arn:aws:lambda:...",
  "ResponseURL": "https://...",
  "StackId": "arn:aws:cloudformation:...",
  "RequestId": "...",
  "ResourceType": "Custom::EnableGuardDuty",
  "LogicalResourceId": "CustomResourceEnableGuardDuty",
  "ResourceProperties": {
    "ServiceToken": "arn:aws:lambda:..."
  }
}
```

### EventBridge Control Tower Lifecycle Event
```json
{
  "source": "aws.controltower",
  "detail-type": "AWS Service Event via CloudTrail",
  "detail": {
    "eventName": "CreateManagedAccount",
    "serviceEventDetails": {
      "createManagedAccountStatus": {
        "account": { "accountId": "..." }
      }
    }
  }
}
```
