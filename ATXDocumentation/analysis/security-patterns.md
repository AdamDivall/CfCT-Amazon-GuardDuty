# Security Patterns

> **Related**: [Error Handling](../behavior/error-handling.md) | [Data Models](../reference/data-models.md) | [Tech Debt](./tech-debt.md) | [Technical Debt Report](../technical-debt-report.md)

## Part 1: Security Implementations (Positive Patterns)

### 1.1 KMS Encryption for GuardDuty Findings

**Location**: `lambda/index.py`, `create_kms_key()` and `create_s3_destination()`

- Customer-managed KMS key created per deployment region
- Key alias: `alias/ControlTowerGuardduty`
- Key rotation enabled via `enable_key_rotation()`
- S3 bucket default encryption set to SSE-KMS with the customer-managed key
- Bucket policy enforces KMS encryption on all objects

**Assessment**: ✅ Strong encryption posture. Customer-managed keys provide audit trail and access control.

### 1.2 S3 Bucket Policy — Encryption Enforcement

**Location**: `lambda/index.py`, `create_s3_destination()` (bucket policy)

5-statement bucket policy enforcing:
1. **GuardDuty service read access**: ACL, List, Location checks
2. **GuardDuty service write access**: PutObject
3. **Deny unencrypted uploads**: Requires `s3:x-amz-server-side-encryption: aws:kms`
4. **Deny incorrect KMS key**: Requires specific KMS key ARN
5. **Deny non-HTTPS**: Requires `aws:SecureTransport: true`

**Assessment**: ✅ Strong bucket policy. Both encryption and transport security enforced.

### 1.3 HTTPS Enforcement

**Location**: `lambda/index.py`, `create_s3_destination()` (bucket policy, statement 5)

```python
{
    'Sid': 'Deny non-HTTPS access',
    'Effect': 'Deny',
    'Principal': '*',
    'Action': 's3:*',
    'Resource': f'arn:aws:s3:::{bucket_name}/*',
    'Condition': {'Bool': {'aws:SecureTransport': 'false'}}
}
```

**Assessment**: ✅ Industry best practice. All S3 access requires TLS.

### 1.4 IAM Organization Condition

**Location**: `enable-guardduty.yaml`, IAM policy for STS AssumeRole

```yaml
Condition:
  StringEquals:
    "aws:PrincipalOrgId": !Ref OrganizationId
```

**Assessment**: ✅ Good practice. Role assumption is scoped to accounts within the organization only.

### 1.5 Cross-Account Role Assumption (STS)

**Location**: `lambda/index.py`, `assume_role()`

- Uses `AWSControlTowerExecution` role (pre-provisioned by Control Tower)
- Creates temporary credentials with a named session (`EnableGuardDuty`)
- Separate sessions for GuardDuty Master Account and Log Archive Account

**Assessment**: ✅ Proper cross-account access pattern. Named sessions enable CloudTrail audit.

### 1.6 KMS Key Rotation

**Location**: `lambda/index.py`, `create_kms_key()`

```python
kms_client.enable_key_rotation(KeyId=key_result['KeyMetadata']['KeyId'])
```

**Assessment**: ✅ AWS best practice per KMS Best Practices whitepaper.

### 1.7 S3 Versioning

**Location**: `lambda/index.py`, `create_s3_destination()`

```python
s3_client.put_bucket_versioning(
    Bucket=bucket_name,
    VersioningConfiguration={'MFADelete': 'Disabled', 'Status': 'Enabled'}
)
```

**Assessment**: ✅ Protects against accidental deletion of findings. MFADelete concern noted below.

### 1.8 S3 Access Logging

**Location**: `lambda/index.py`, `create_s3_destination()`

- Access logs sent to `aws-controltower-s3-access-logs-{account_id}-{region}`
- Prefix: `guardduty-logs`
- Leverages existing Control Tower logging infrastructure

**Assessment**: ✅ Provides audit trail for bucket access.

### 1.9 IAM Least Privilege (Partial)

**Location**: `enable-guardduty.yaml`, IAM policy

- GuardDuty actions are enumerated (12 specific actions, not `guardduty:*`)
- S3 actions are scoped to the specific bucket ARN
- Organizations actions split between wildcard and scoped resources

**Assessment**: ⚠️ Partially implemented. GuardDuty and KMS use wildcard resources.

---

## Part 2: Security Concerns

### 2.1 KMS Key Policy — Overly Broad Root Access — **Medium**

**Location**: `lambda/index.py`, `create_kms_key()` (key policy, statement 1)

```python
{
    'Sid': 'Enable IAM User Permissions',
    'Principal': {'AWS': f'arn:aws:iam::{guardduty_master_account_id}:root'},
    'Action': 'kms:*',
    'Resource': '*'
}
```

**Concern**: Grants ALL KMS actions (`kms:*`) to the entire root account. Any IAM principal in the GuardDuty Master Account could potentially manage the key.

**Recommendation**: Restrict to specific KMS management actions or a specific admin role.

### 2.2 No S3 Public Access Block — **Medium**

**Location**: `lambda/index.py`, `create_s3_destination()`

**Concern**: The S3 bucket is created without calling `put_public_access_block()`. While the bucket policy restricts access to the GuardDuty service, the bucket could potentially be made public through other means.

**Recommendation**: Add `put_public_access_block()` with all four blocks enabled:
```python
s3_client.put_public_access_block(
    Bucket=bucket_name,
    PublicAccessBlockConfiguration={
        'BlockPublicAcls': True,
        'IgnorePublicAcls': True,
        'BlockPublicPolicy': True,
        'RestrictPublicBuckets': True
    }
)
```

### 2.3 MFADelete Disabled — **Medium**

**Location**: `lambda/index.py`, `create_s3_destination()`

```python
'VersioningConfiguration': {'MFADelete': 'Disabled', 'Status': 'Enabled'}
```

**Concern**: MFA Delete is explicitly disabled. An attacker with the right IAM permissions could delete object versions.

**Note**: MFA Delete requires root credentials to enable and may not be practical for automated deployments. This is an accepted risk in many organizations.

### 2.4 Wildcard Resources in IAM Policy — **Medium**

**Location**: `enable-guardduty.yaml`, IAM policy statements

Wildcard (`"*"`) resources used for:
- GuardDuty actions (12 actions on `Resource: "*"`)
- KMS actions (4 actions on `Resource: "*"`)
- Organizations listing actions (5 actions on `Resource: "*"`)
- CloudFormation ListStackInstances (on `Resource: "*"`)

**Concern**: While many of these actions do not support resource-level permissions, KMS actions could be scoped using conditions.

**Recommendation**: Add condition keys where possible (e.g., `kms:ViaService`, `kms:CallerAccount`).

### 2.5 No Input Validation — **Low**

**Location**: `lambda/index.py`, module-level variables

```python
guardduty_master_account_id = os.environ['GUARDDUTY_MASTER_ACCOUNT_ID']
log_archive_account_id = os.environ['LOG_ARCHIVE_ACCOUNT_ID']
role_to_assume = os.environ['ROLE_TO_ASSUME']
```

**Concern**: No validation of environment variable values (e.g., 12-digit account IDs, valid role names). Malformed values would cause cryptic downstream errors.

**Note**: CloudFormation parameter constraints provide input validation at deployment time, partially mitigating this concern.

### 2.6 Hardcoded IAM ARN Format — **Low**

**Location**: `lambda/index.py`, `assume_role()`

```python
RoleArn=f'arn:aws:iam::{aws_account_id}:role/{role_to_assume}'
```

**Concern**: Assumes standard AWS partition (`aws`). Does not handle `aws-cn` (China) or `aws-us-gov` (GovCloud) partitions, despite including GovCloud regions in the `allowed_regions` list.

**Recommendation**: Use `boto3.Session().get_partition_for_region()` or a partition mapping.

### 2.7 Credential Logging Risk — **Low**

**Location**: `lambda/index.py`, `assume_role()`

```python
print(f"Assumed session for Account ID: {aws_account_id}.")
```

**Assessment**: Print statements log to CloudWatch. While credentials are not logged, excessive logging of account IDs and operations creates a detailed operational trail that should be secured.

---

## Security Posture Summary

| Category | Implementation | Gaps |
|---|---|---|
| **Encryption at Rest** | ✅ KMS + SSE-KMS | KMS policy too broad |
| **Encryption in Transit** | ✅ HTTPS enforcement | — |
| **Access Control** | ✅ IAM + STS + Bucket Policy | Wildcard resources, no S3 public block |
| **Key Management** | ✅ Customer-managed KMS + rotation | Root `kms:*` access |
| **Audit Trail** | ✅ S3 access logging + CloudTrail | No CloudWatch alarms |
| **Data Protection** | ✅ S3 versioning | MFADelete disabled |
| **Input Validation** | ⚠️ CFN parameter validation | No Lambda-level validation |
| **Error Handling** | ⚠️ Catches errors | Broad exceptions mask issues |
