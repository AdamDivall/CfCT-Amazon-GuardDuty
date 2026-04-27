# Data Models — CfCT-Amazon-GuardDuty

> **Source:** [`lambda/index.py`](../../lambda/index.py) | [`enable-guardduty.yaml`](../../enable-guardduty.yaml)

---

## 1. Python Type Definitions (from Type Hints)

### Event Dictionary
```python
# CloudFormation Custom Resource event
event: dict[str, Any] = {
    "RequestType": str,        # "Create" | "Update" | "Delete"
    "ServiceToken": str,       # Lambda ARN
    "ResponseURL": str,        # Pre-signed S3 URL
    "StackId": str,           # CloudFormation stack ARN
    "RequestId": str,         # Unique request ID
    "ResourceType": str,      # "Custom::EnableGuardDuty"
    "LogicalResourceId": str, # "CustomResourceEnableGuardDuty"
    "ResourceProperties": dict
}
```

### Account Dictionary (from Organizations)
```python
account: dict[str, Any] = {
    "Id": str,                # 12-digit AWS account ID
    "Arn": str,               # Account ARN
    "Email": str,             # Account email
    "Name": str,              # Account name
    "Status": str,            # "ACTIVE" | "SUSPENDED"
    "JoinedMethod": str,      # "INVITED" | "CREATED"
    "JoinedTimestamp": datetime
}
```

### Destination Properties
```python
destination_properties: dict[str, str] = {
    "DestinationArn": str,    # "arn:{partition}:s3:::{bucket_name}"
    "KmsKeyArn": str          # "arn:{partition}:kms:{region}:{account}:key/{id}"
}
```

### Member Details
```python
details: list[dict[str, str]] = [
    {
        "AccountId": str,     # 12-digit member account ID
        "Email": str          # Member account email
    }
]
```

---

## 2. CloudFormation Parameter Types

| Parameter | Type | Constraints | Default |
|---|---|---|---|
| `OrganizationId` | `String` | MinLength: 12, MaxLength: 12, Pattern: `^[o][\-][a-z0-9]{10}$` | — (required) |
| `GuardDutyMasterAccountId` | `String` | MinLength: 12, MaxLength: 12, Pattern: `^[0-9]{12}$` | — (required) |
| `LogArchiveAccountId` | `String` | MinLength: 12, MaxLength: 12, Pattern: `^[0-9]{12}$` | — (required) |
| `S3SourceBucket` | `String` | — | — (required) |
| `S3Key` | `String` | — | — (required) |
| `RoleToAssume` | `String` | — | `AWSControlTowerExecution` |

---

## 3. S3 Bucket Policy Structure

Defined in `create_s3_destination()` (Lines 165–216):

```python
bucket_policy: dict = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AWSBucketPermissionsCheck",
            "Effect": "Allow",
            "Principal": {"Service": "guardduty.amazonaws.com"},
            "Action": ["s3:GetBucketAcl", "s3:ListBucket", "s3:GetBucketLocation"],
            "Resource": "arn:{partition}:s3:::{bucket_name}",
            "Condition": {"StringEquals": {"aws:SourceAccount": "{master_account_id}"}}
        },
        {
            "Sid": "AWSBucketDelivery",
            "Effect": "Allow",
            "Principal": {"Service": "guardduty.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": "arn:{partition}:s3:::{bucket_name}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": "{master_account_id}"}}
        },
        {
            "Sid": "DenyUnencryptedObjectUploads",
            "Effect": "Deny",
            "Principal": {"Service": "guardduty.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": "arn:{partition}:s3:::{bucket_name}/*",
            "Condition": {"StringNotEquals": {"s3:x-amz-server-side-encryption": "aws:kms"}}
        },
        {
            "Sid": "DenyIncorrectEncryptionHeader",
            "Effect": "Deny",
            "Principal": {"Service": "guardduty.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": "arn:{partition}:s3:::{bucket_name}/*",
            "Condition": {"StringNotEquals": {"s3:x-amz-server-side-encryption-aws-kms-key-id": "{kms_key_arn}"}}
        },
        {
            "Sid": "DenyNonHTTPSAccess",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": "arn:{partition}:s3:::{bucket_name}/*",
            "Condition": {"Bool": {"aws:SecureTransport": "false"}}
        }
    ]
}
```

---

## 4. KMS Key Policy Structure

Defined in `create_kms_key()` (Lines 277–310):

```python
key_policy: dict = {
    "Version": "2012-10-17",
    "Id": "auto-controltower-guardduty",
    "Statement": [
        {
            "Sid": "Enable IAM User Permissions",
            "Principal": {"AWS": "arn:{partition}:iam::{master_account_id}:root"},
            "Action": "kms:*",
            "Resource": "*"
        },
        {
            "Sid": "Allow access for Key Administrators",
            "Principal": {"AWS": "arn:{partition}:iam::{master_account_id}:role/AWSControlTowerExecution"},
            "Action": ["kms:Create*", "kms:Describe*", "kms:Enable*", ...],
            "Resource": "*"
        },
        {
            "Sid": "Allow use of the key",
            "Principal": {"Service": "guardduty.amazonaws.com"},
            "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", ...],
            "Resource": "*"
        },
        {
            "Sid": "Allow attachment of persistent resources",
            "Principal": {"Service": "guardduty.amazonaws.com"},
            "Action": ["kms:CreateGrant", "kms:ListGrants", "kms:RevokeGrant"],
            "Resource": "*",
            "Condition": {"Bool": {"kms:GrantIsForAWSResource": "true"}}
        }
    ]
}
```

---

## 5. GuardDuty Features Configuration

### Detector Features (Line 409)
```python
guardduty_features: list[dict[str, str]] = [
    {"Name": "S3_DATA_EVENTS", "Status": "ENABLED"},
    {"Name": "EKS_AUDIT_LOGS", "Status": "ENABLED"},
    {"Name": "EBS_MALWARE_PROTECTION", "Status": "ENABLED"},
    {"Name": "RDS_LOGIN_EVENTS", "Status": "ENABLED"},
    {"Name": "LAMBDA_NETWORK_LOGS", "Status": "ENABLED"},
    {"Name": "RUNTIME_MONITORING", "Status": "ENABLED"},
]
```

### Organization Features (Line 419)
```python
org_features: list[dict[str, str]] = [
    {"Name": "S3_DATA_EVENTS", "AutoEnable": "NEW"},
    {"Name": "EKS_AUDIT_LOGS", "AutoEnable": "NEW"},
    {"Name": "EBS_MALWARE_PROTECTION", "AutoEnable": "NEW"},
    {"Name": "RDS_LOGIN_EVENTS", "AutoEnable": "NEW"},
    {"Name": "LAMBDA_NETWORK_LOGS", "AutoEnable": "NEW"},
    {"Name": "RUNTIME_MONITORING", "AutoEnable": "NEW"},
]
```

---

## 6. Environment Variable Configuration

```python
# Module-level globals (Lines 14-16)
guardduty_master_account_id: str  # From GUARDDUTY_MASTER_ACCOUNT_ID
log_archive_account_id: str       # From LOG_ARCHIVE_ACCOUNT_ID
role_to_assume: str               # From ROLE_TO_ASSUME
```

---

## Related Documentation

- [Interfaces](interfaces.md)
- [API Reference](api-reference.md)
- [Program Structure](program-structure.md)
- [Business Logic](../behavior/business-logic.md)
