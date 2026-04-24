# Data Models

> **Related**: [Interfaces](./interfaces.md) | [Program Structure](./program-structure.md) | [API Reference](./api-reference.md) | [Security Patterns](../analysis/security-patterns.md)

## 1. Runtime Data Structures

### Account Object (from Organizations API)
**Used by**: `get_all_accounts()`, `enable_guardduty_member()`, `disable_guardduty_member()`
```python
{
    'Id': '123456789012',           # 12-digit Account ID
    'Arn': 'arn:aws:organizations::...',
    'Email': 'account@example.com',
    'Name': 'Account Name',
    'Status': 'ACTIVE',            # Filtered to only ACTIVE
    'JoinedMethod': 'CREATED',
    'JoinedTimestamp': datetime(...)
}
```

### Publishing Destination Properties
**Produced by**: `create_s3_destination()` | **Consumed by**: `enable_guardduty_member()`
```python
{
    'DestinationArn': 'arn:aws:s3:::guardduty-{account_id}-{region}',
    'KmsKeyArn': 'arn:aws:kms:{region}:{account_id}:key/{key_id}'
}
```

### Member Account Details (for batch creation)
**Produced in**: `enable_guardduty_member()` | **Consumed by**: `create_members()` API
```python
[
    {
        'AccountId': '123456789012',
        'Email': 'account@example.com'
    },
    # ... (batched in groups of 50)
]
```

### Detector ID List
**Produced by**: `list_detectors()` API | **Consumed by**: Multiple functions
```python
{
    'DetectorIds': ['abc123def456...']  # Usually single element
}
```

---

## 2. Policy Documents

### S3 Bucket Policy
**Location**: `lambda/index.py`, `create_s3_destination()` (lines ~183-230)

```python
{
    'Version': '2012-10-17',
    'Statement': [
        {
            'Sid': 'AWSBucketPermissionsCheck',
            'Effect': 'Allow',
            'Principal': {'Service': 'guardduty.amazonaws.com'},
            'Action': ['s3:GetBucketAcl', 's3:ListBucket', 's3:GetBucketLocation'],
            'Resource': 'arn:aws:s3:::{bucket_name}'
        },
        {
            'Sid': 'AWSBucketDelivery',
            'Effect': 'Allow',
            'Principal': {'Service': 'guardduty.amazonaws.com'},
            'Action': 's3:PutObject',
            'Resource': 'arn:aws:s3:::{bucket_name}/*'
        },
        {
            'Sid': 'Deny unencrypted object uploads. This is optional',
            'Effect': 'Deny',
            'Principal': {'Service': 'guardduty.amazonaws.com'},
            'Action': 's3:PutObject',
            'Resource': 'arn:aws:s3:::{bucket_name}/*',
            'Condition': {'StringNotEquals': {'s3:x-amz-server-side-encryption': 'aws:kms'}}
        },
        {
            'Sid': 'Deny incorrect encryption header. This is optional',
            'Effect': 'Deny',
            'Principal': {'Service': 'guardduty.amazonaws.com'},
            'Action': 's3:PutObject',
            'Resource': 'arn:aws:s3:::{bucket_name}/*',
            'Condition': {'StringNotEquals': {'s3:x-amz-server-side-encryption-aws-kms-key-id': kms_key_arn}}
        },
        {
            'Sid': 'Deny non-HTTPS access',
            'Effect': 'Deny',
            'Principal': '*',
            'Action': 's3:*',
            'Resource': 'arn:aws:s3:::{bucket_name}/*',
            'Condition': {'Bool': {'aws:SecureTransport': 'false'}}
        }
    ]
}
```

### KMS Key Policy
**Location**: `lambda/index.py`, `create_kms_key()` (lines ~270-305)

```python
{
    'Version': '2012-10-17',
    'Id': 'auto-controltower-guardduty',
    'Statement': [
        {
            'Sid': 'Enable IAM User Permissions',
            'Effect': 'Allow',
            'Principal': {'AWS': 'arn:aws:iam::{master_account_id}:root'},
            'Action': 'kms:*',              # ⚠️ Overly broad
            'Resource': '*'
        },
        {
            'Sid': 'Allow access for Key Administrators',
            'Effect': 'Allow',
            'Principal': {'AWS': 'arn:aws:iam::{master_account_id}:role/AWSControlTowerExecution'},
            'Action': ['kms:Create*', 'kms:Describe*', 'kms:Enable*', 'kms:List*',
                       'kms:Put*', 'kms:Update*', 'kms:Revoke*', 'kms:Disable*',
                       'kms:Get*', 'kms:Delete*', 'kms:TagResource', 'kms:UntagResource',
                       'kms:ScheduleKeyDeletion', 'kms:CancelKeyDeletion'],
            'Resource': '*'
        },
        {
            'Sid': 'Allow use of the key',
            'Effect': 'Allow',
            'Principal': {'Service': 'guardduty.amazonaws.com'},
            'Action': ['kms:Encrypt', 'kms:Decrypt', 'kms:ReEncrypt*',
                       'kms:GenerateDataKey*', 'kms:DescribeKey'],
            'Resource': '*'
        },
        {
            'Sid': 'Allow attachment of persistent resources',
            'Effect': 'Allow',
            'Principal': {'Service': 'guardduty.amazonaws.com'},
            'Action': ['kms:CreateGrant', 'kms:ListGrants', 'kms:RevokeGrant'],
            'Resource': '*',
            'Condition': {'Bool': {'kms:GrantIsForAWSResource': 'true'}}
        }
    ]
}
```

---

## 3. Configuration Data

### S3 Bucket Configuration
**Location**: `lambda/index.py`, `create_s3_destination()`

| Config | Value |
|---|---|
| **Bucket Name** | `guardduty-{account_id}-{region}` |
| **Encryption** | SSE-KMS with customer-managed key |
| **Versioning** | Enabled, MFADelete=Disabled |
| **Access Logging** | Target: `aws-controltower-s3-access-logs-{account_id}-{region}`, Prefix: `guardduty-logs` |
| **Bucket Policy** | GuardDuty service access, KMS enforcement, HTTPS enforcement |

### Allowed Regions for Bucket Creation
**Location**: `lambda/index.py`, `create_s3_destination()` (line ~168)

```python
allowed_regions = [
    'af-south-1', 'ap-east-1', 'ap-northeast-1', 'ap-northeast-2', 'ap-northeast-3',
    'ap-south-1', 'ap-southeast-1', 'ap-southeast-2', 'ca-central-1', 'cn-north-1',
    'cn-northwest-1', 'eu-central-1', 'eu-north-1', 'eu-south-1', 'eu-west-1',
    'eu-west-2', 'eu-west-3', 'me-south-1', 'sa-east-1', 'us-east-2',
    'us-gov-east-1', 'us-gov-west-1', 'us-west-1', 'us-west-2'
]
```
**Notable**: `us-east-1` is NOT in this list — it falls through to the else branch (no LocationConstraint needed).

### KMS Key Configuration
| Config | Value |
|---|---|
| **Key Alias** | `alias/ControlTowerGuardduty` |
| **Description** | `The Encryption Key to Encrypt/Decrypt Amazon GuardDuty findings` |
| **Key Rotation** | Enabled |
| **Key Policy ID** | `auto-controltower-guardduty` |

---

## 4. CloudFormation Data Structures

### IAM Policy Document
**Location**: `enable-guardduty.yaml`, `LambdaRoleEnableGuardDuty` resource

7 IAM policy statements covering: STS, GuardDuty, S3, KMS, Organizations (2 statements), CloudFormation

### EventBridge Event Pattern
**Location**: `enable-guardduty.yaml`, `LifeCycleRuleGuardDuty` resource

```json
{
    "source": ["aws.controltower"],
    "detail-type": ["AWS Service Event via CloudTrail"],
    "detail": {
        "eventName": ["CreateManagedAccount"]
    }
}
```

### DataSources Configuration (Deprecated)
**Location**: `lambda/index.py`, `enable_guardduty_member()`

```python
# Used in update_detector and update_organization_configuration
{
    'S3Logs': {'Enable': True},
    'Kubernetes': {'AuditLogs': {'Enable': True}}
}
```
