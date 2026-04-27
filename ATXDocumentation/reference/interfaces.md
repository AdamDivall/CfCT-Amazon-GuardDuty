# Interfaces — CfCT-Amazon-GuardDuty

> **Source:** [`lambda/index.py`](../../lambda/index.py) | [`enable-guardduty.yaml`](../../enable-guardduty.yaml)

---

## 1. Lambda Handler Interface

### CloudFormation Custom Resource Event

The `lambda_handler()` receives this event structure when invoked by CloudFormation:

```python
event: dict[str, Any] = {
    "RequestType": "Create" | "Update" | "Delete",
    "ServiceToken": "arn:aws:lambda:...:function:Lambda-Enable-GuardDuty",
    "ResponseURL": "https://cloudformation-custom-resource-response-...",
    "StackId": "arn:aws:cloudformation:...:stack/...",
    "RequestId": "unique-id-for-request",
    "ResourceType": "Custom::EnableGuardDuty",
    "LogicalResourceId": "CustomResourceEnableGuardDuty",
    "ResourceProperties": {
        "ServiceToken": "arn:aws:lambda:...:function:Lambda-Enable-GuardDuty"
    }
}
```

### EventBridge Event

When triggered by the EventBridge Rule (`LifeCycleRuleGuardDuty`):

```python
event: dict[str, Any] = {
    "version": "0",
    "id": "event-id",
    "detail-type": "AWS Service Event via CloudTrail",
    "source": "aws.controltower",
    "account": "management-account-id",
    "time": "2024-01-01T00:00:00Z",
    "region": "us-east-1",
    "detail": {
        "eventName": "CreateManagedAccount",
        "serviceEventDetails": {
            "createManagedAccountStatus": {
                "account": {
                    "accountId": "new-account-id",
                    "accountName": "NewAccount"
                },
                "state": "SUCCEEDED"
            }
        }
    }
}
```

**Key Distinction:** EventBridge events do NOT contain the `RequestType` key, which is how `lambda_handler()` distinguishes the two invocation paths (Line 49).

### Lambda Context Object

```python
context: Any  # AWS Lambda context object
# Used by cfnresponse.send() for:
# - context.log_stream_name
# - Response signaling back to CloudFormation
```

---

## 2. Function Contracts

### `get_partition() → str`
- **Preconditions:** Lambda execution role has `sts:GetCallerIdentity` permission
- **Postconditions:** Returns `"aws"`, `"aws-cn"`, or `"aws-us-gov"`
- **Side Effects:** Makes one STS API call

### `_enable_guardduty_workflow(...) → None`
- **Preconditions:** Valid assumed session, non-empty region lists, non-empty accounts list
- **Postconditions:** GuardDuty enabled in all applicable regions with publishing destination configured
- **Side Effects:** Creates S3 bucket, KMS key, GuardDuty detectors, enrolls members

### `get_control_tower_regions() → list[str]`
- **Preconditions:** Lambda execution role has `cloudformation:ListStackInstances` permission
- **Postconditions:** Returns list of region strings; never empty (falls back to hardcoded)
- **Side Effects:** Makes CloudFormation API calls

### `assume_role(aws_account_id: str, role_to_assume: str) → boto3.Session`
- **Preconditions:** Role exists in target account; trust policy allows Lambda's role
- **Postconditions:** Returns active boto3 Session with temporary credentials
- **Side Effects:** Makes STS API call; credentials valid for default duration

### `get_all_accounts() → list[dict[str, Any]]`
- **Preconditions:** Lambda runs in Management Account with `organizations:ListAccounts`
- **Postconditions:** Returns list of ACTIVE account dicts (may be empty)
- **Side Effects:** Makes Organizations API calls (paginated)

### `create_s3_destination(sts_session: boto3.Session) → dict[str, str]`
- **Preconditions:** Valid session for GuardDuty master account
- **Postconditions:** Returns `{"DestinationArn": "...", "KmsKeyArn": "..."}`
- **Side Effects:** Creates S3 bucket, KMS key, sets bucket policy/encryption/versioning/logging

### `create_kms_key(session: boto3.Session, region: str) → str`
- **Preconditions:** Valid session with KMS permissions
- **Postconditions:** Returns KMS key ARN string
- **Side Effects:** May create key and alias; enables key rotation

### `enable_guardduty_master(region: str) → bool`
- **Preconditions:** Lambda runs in Management Account
- **Postconditions:** Returns `True` if region should be skipped, `False` if OK
- **Side Effects:** May create detector and delegate admin

### `enable_guardduty_member(...) → None`
- **Preconditions:** Valid delegated admin session; detector exists
- **Postconditions:** Publishing destination configured; features enabled; members enrolled
- **Side Effects:** Multiple GuardDuty API calls per region

### `chunks(lst: list, n: int) → Generator`
- **Preconditions:** `n > 0`
- **Postconditions:** Yields sublists of maximum size `n`
- **Side Effects:** None (pure generator)

### `disable_guardduty_master() → None`
- **Preconditions:** Lambda runs in Management Account
- **Postconditions:** Delegated admin disabled (or error logged)
- **Side Effects:** GuardDuty API call

### `disable_guardduty_member(...) → None`
- **Preconditions:** Valid delegated admin session
- **Postconditions:** Member detectors deleted (best effort)
- **Side Effects:** Assumes role into each member account; deletes detectors

---

## 3. AWS SDK Client Interfaces Used

| Client | Service | Key Methods Used |
|---|---|---|
| `boto3.client('sts')` | AWS STS | `get_caller_identity()`, `assume_role()` |
| `boto3.client('organizations')` | Organizations | `list_accounts()` (paginated) |
| `boto3.client('cloudformation')` | CloudFormation | `list_stack_instances()` (paginated) |
| `boto3.client('guardduty')` | GuardDuty | `list_detectors()`, `create_detector()`, `list_organization_admin_accounts()`, `enable_organization_admin_account()`, `disable_organization_admin_account()`, `list_publishing_destinations()`, `create_publishing_destination()`, `update_publishing_destination()`, `update_detector()`, `update_organization_configuration()`, `create_members()`, `update_member_detectors()`, `delete_detector()` |
| `session.client('s3')` | Amazon S3 | `create_bucket()`, `put_bucket_policy()`, `put_bucket_encryption()`, `put_bucket_versioning()`, `put_bucket_logging()` |
| `session.client('kms')` | AWS KMS | `describe_key()`, `create_key()`, `create_alias()`, `enable_key_rotation()` |

---

## Related Documentation

- [API Reference](api-reference.md)
- [Data Models](data-models.md)
- [Program Structure](program-structure.md)
- [Dependencies](../architecture/dependencies.md)
