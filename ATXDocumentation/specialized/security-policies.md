# Specialized Security Documentation — IAM, KMS, S3, and EventBridge Patterns

> **Related**: [Security Patterns](../analysis/security-patterns.md) | [Data Models](../reference/data-models.md) | [Components](../architecture/components.md)

## 1. IAM Policy Patterns

### Lambda Execution Role Policy

**Source**: `enable-guardduty.yaml`, `LambdaRoleEnableGuardDuty`

**Trust Policy** (AssumeRolePolicyDocument):
```yaml
Principal:
  Service: lambda.amazonaws.com
Action: sts:AssumeRole
```

**Managed Policy**: `arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole`
- Provides CloudWatch Logs write access

**Inline Policy** (`Enable-GuardDuty`) — 7 Statements:

| # | Actions | Resource | Condition | Purpose |
|---|---|---|---|---|
| 1 | `sts:AssumeRole` | `arn:aws:iam::*:role/${RoleToAssume}` | `aws:PrincipalOrgId = {OrgId}` | Cross-account access |
| 2 | 12 GuardDuty actions | `*` | None | GuardDuty management |
| 3 | 6 S3 actions | Specific bucket ARN | None | S3 bucket management |
| 4 | `s3:GetObject` | Specific bucket ARN + `/*` | None | S3 object access |
| 5 | 4 KMS actions | `*` | None | KMS key management |
| 6 | 5 Orgs list actions | `*` | None | Organization enumeration |
| 7 | 3 Orgs describe/register | Scoped account/OU ARNs | None | Account/OU management |
| 8 | `cloudformation:ListStackInstances` | `*` | None | Region discovery |

**Security Analysis**:
- ✅ STS AssumeRole is scoped by Organization ID condition
- ✅ S3 actions are scoped to specific bucket ARN
- ⚠️ GuardDuty, KMS, and some Orgs actions use wildcard resources
- ⚠️ Note: Many of these services don't support resource-level IAM permissions

---

## 2. KMS Key Policy Patterns

**Source**: `lambda/index.py`, `create_kms_key()` function

### Key Policy Structure

| Statement | Principal | Actions | Resource | Condition |
|---|---|---|---|---|
| Root Access | `arn:aws:iam::{master_acct}:root` | `kms:*` | `*` | None |
| Admin Access | `arn:aws:iam::{master_acct}:role/AWSControlTowerExecution` | 14 admin actions | `*` | None |
| Service Access | `guardduty.amazonaws.com` | 5 crypto actions | `*` | None |
| Grant Access | `guardduty.amazonaws.com` | 3 grant actions | `*` | `kms:GrantIsForAWSResource: true` |

### Pattern Notes
- **Root Statement**: Standard AWS KMS pattern allowing the account to manage the key via IAM policies. The `kms:*` grant is a common pattern but overly permissive.
- **Admin Statement**: Scoped to the AWSControlTowerExecution role for key administration
- **Service Statements**: Allow GuardDuty to encrypt findings and manage grants
- **Grant Condition**: `kms:GrantIsForAWSResource` ensures grants are only for AWS service integrations

---

## 3. S3 Bucket Policy Patterns

**Source**: `lambda/index.py`, `create_s3_destination()` function

### Bucket Policy Structure

| Statement | Effect | Principal | Actions | Condition |
|---|---|---|---|---|
| AWSBucketPermissionsCheck | Allow | `guardduty.amazonaws.com` | GetBucketAcl, ListBucket, GetBucketLocation | None |
| AWSBucketDelivery | Allow | `guardduty.amazonaws.com` | PutObject | None |
| Deny Unencrypted | Deny | `guardduty.amazonaws.com` | PutObject | `s3:x-amz-server-side-encryption != aws:kms` |
| Deny Wrong Key | Deny | `guardduty.amazonaws.com` | PutObject | `s3:x-amz-server-side-encryption-aws-kms-key-id != {key_arn}` |
| Deny Non-HTTPS | Deny | `*` | `s3:*` | `aws:SecureTransport = false` |

### Pattern Notes
- **Defense in Depth**: Multiple deny statements create layered protection
- **Encryption Enforcement**: Two deny statements ensure both (a) encryption is used AND (b) the correct key is used
- **Transport Security**: HTTPS enforcement applies to ALL principals (not just GuardDuty)
- **Missing**: No `s3:PutBucketPolicy` deny to prevent policy tampering; no public access block

### S3 Configuration Stack
```
Bucket Policy     → Who can access and what actions
Default Encryption → SSE-KMS with customer-managed key
Versioning        → Enabled (MFADelete: Disabled)
Access Logging    → Target: aws-controltower-s3-access-logs-{acct}-{region}
                    Prefix: guardduty-logs
```

---

## 4. EventBridge Rule Patterns

**Source**: `enable-guardduty.yaml`, `LifeCycleRuleGuardDuty`

### Event Pattern
```json
{
    "source": ["aws.controltower"],
    "detail-type": ["AWS Service Event via CloudTrail"],
    "detail": {
        "eventName": ["CreateManagedAccount"]
    }
}
```

### Pattern Notes
- **Event Source**: Control Tower generates events for lifecycle operations
- **Specificity**: Only matches `CreateManagedAccount` — does not trigger on `UpdateManagedAccount` or `DeregisterManagedAccount`
- **Event Flow**: Control Tower → CloudTrail → EventBridge → Lambda
- **Target Configuration**: Single target (Lambda function) with default retry policy

### Lambda Permission
```yaml
Principal: events.amazonaws.com
Action: lambda:InvokeFunction
SourceArn: EventBridge Rule ARN
```

---

## 5. Cross-Account Access Pattern

### STS AssumeRole Configuration
```
Lambda (Management Account)
    │
    ├── RoleArn: arn:aws:iam::{target_account}:role/AWSControlTowerExecution
    │   RoleSessionName: EnableGuardDuty
    │   Duration: Default (3600s)
    │
    └── Returns: boto3.Session with temporary credentials
         ├── AccessKeyId
         ├── SecretAccessKey
         └── SessionToken
```

### IAM Constraint on Role Assumption
```yaml
Condition:
  StringEquals:
    aws:PrincipalOrgId: !Ref OrganizationId
```

This ensures the Lambda can only assume roles in accounts that belong to the same AWS Organization.

---

## 6. Security Control Summary Matrix

| Control | Implemented | Status |
|---|---|---|
| Encryption at rest (KMS) | ✅ | Active |
| Encryption in transit (HTTPS) | ✅ | Active |
| Key rotation | ✅ | Active |
| Bucket versioning | ✅ | Active |
| Access logging | ✅ | Active |
| Organization-scoped access | ✅ | Active |
| Named STS sessions | ✅ | Active |
| GuardDuty encryption enforcement | ✅ | Active |
| S3 public access block | ❌ | Not implemented |
| MFA Delete | ❌ | Explicitly disabled |
| Least privilege IAM (full) | ⚠️ | Partial |
| Input validation | ⚠️ | CFN only (not Lambda) |
