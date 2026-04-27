# Security Patterns — CfCT-Amazon-GuardDuty

> **Sources:** [`lambda/index.py`](../../lambda/index.py) | [`enable-guardduty.yaml`](../../enable-guardduty.yaml)

---

## Overall Security Assessment: ✅ Good

The project demonstrates strong security practices for a multi-account AWS orchestration solution. Key security mechanisms include confused deputy protection, HTTPS enforcement, KMS encryption, and cross-account role assumption scoped by Organization ID.

---

## 1. IAM Least-Privilege Analysis (`LambdaRoleEnableGuardDuty`)

### Trust Policy
```yaml
Principal:
  Service: lambda.amazonaws.com
Action: sts:AssumeRole
```
**Assessment:** ✅ Properly scoped to Lambda service only.

### Policy Statement Analysis

| # | Actions | Resource | Assessment |
|---|---|---|---|
| 1 | `sts:AssumeRole` | `arn:{partition}:iam::*:role/{RoleToAssume}` with `aws:PrincipalOrgId` condition | ✅ Scoped by Org ID |
| 2 | 13 GuardDuty actions | `*` | ⚠️ Wildcard — acceptable for GuardDuty (no resource-level permissions available for most operations) |
| 3 | 6 S3 actions | Specific bucket ARN | ✅ Properly scoped |
| 4 | `s3:GetObject` | Specific bucket ARN with `/*` | ✅ Properly scoped |
| 5 | 4 KMS actions | `*` | ⚠️ Wildcard — `CreateKey` requires `*`, others could be scoped post-creation |
| 6 | 5 Organizations actions | `*` | ⚠️ Wildcard — acceptable (org-level operations) |
| 7 | 3 Organizations actions | Specific account/OU ARNs | ✅ Properly scoped |
| 8 | `cloudformation:ListStackInstances` | `*` | ⚠️ Read-only, low risk |
| — | `AWSLambdaBasicExecutionRole` | Managed policy | ✅ Standard for Lambda logging |

**Overall IAM Assessment:** Good. Wildcard resources are used where necessary (GuardDuty, KMS creation, Organizations listing) but S3 and Organizations-specific actions are scoped. The `sts:AssumeRole` permission is critically scoped with `aws:PrincipalOrgId` condition.

---

## 2. Cross-Account Role Assumption Security

### STS AssumeRole Configuration
**Location:** `assume_role()` (Line 103), `enable-guardduty.yaml` (IAM Policy Statement 1)

```yaml
# IAM Policy
Action: sts:AssumeRole
Resource: !Sub "arn:${AWS::Partition}:iam::*:role/${RoleToAssume}"
Condition:
  StringEquals:
    "aws:PrincipalOrgId": !Ref OrganizationId
```

**Security Measures:**
- ✅ **Organization ID condition** prevents assuming roles outside the organization
- ✅ **Specific role name** — cannot assume arbitrary roles (scoped to `RoleToAssume` parameter)
- ✅ **Dynamic partition** — supports multi-partition deployments
- ⚠️ **Wildcard account** (`*`) — allows assumption in any account within the org (by design for multi-account management)

### Session Management
```python
# Line 110-115
response = sts_client.assume_role(
    RoleArn=f'arn:{partition}:iam::{aws_account_id}:role/{role_to_assume}',
    RoleSessionName='EnableGuardDuty'
)
```
- ✅ Named session (`EnableGuardDuty`) for CloudTrail auditing
- ⚠️ Default session duration (1 hour) — could be tightened for shorter operations

---

## 3. KMS Key Policy Security

**Location:** `create_kms_key()` (Lines 277–310)

| Statement | Principal | Access Level | Assessment |
|---|---|---|---|
| Enable IAM User Permissions | `arn:{partition}:iam::{master_account_id}:root` | `kms:*` (full) | ⚠️ Root account full access — standard practice for key admin but broad |
| Key Administrators | `AWSControlTowerExecution` role | Admin actions | ✅ Scoped to admin operations |
| Allow use of key | `guardduty.amazonaws.com` service | Encrypt/Decrypt | ✅ Properly scoped to GuardDuty service |
| Persistent resources | `guardduty.amazonaws.com` service | Grant operations | ✅ Condition: `kms:GrantIsForAWSResource` |

**Additional Security:**
- ✅ **Key rotation enabled** (Line 320)
- ✅ **Alias-based lookup** for idempotency
- ✅ **Separation of admin and usage permissions**

---

## 4. S3 Bucket Policy Security

**Location:** `create_s3_destination()` (Lines 165–216)

### Confused Deputy Protection
```python
"Condition": {
    "StringEquals": {
        "aws:SourceAccount": guardduty_master_account_id
    }
}
```
✅ **Applied to:** `AWSBucketPermissionsCheck` and `AWSBucketDelivery` statements. Prevents other accounts from writing to the bucket via the GuardDuty service.

### HTTPS Enforcement
```python
{
    "Sid": "DenyNonHTTPSAccess",
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:*",
    "Resource": f"arn:{partition}:s3:::{bucket_name}/*",
    "Condition": {"Bool": {"aws:SecureTransport": "false"}}
}
```
✅ All non-HTTPS access is denied.

### Encryption Enforcement
Two Deny statements ensure:
1. ✅ Objects MUST use `aws:kms` server-side encryption
2. ✅ Objects MUST use the specific KMS key (not any KMS key)

### Additional Bucket Security
- ✅ **Server-side encryption** configured as default (KMS)
- ✅ **Versioning** enabled
- ✅ **Access logging** enabled (to Control Tower access logging bucket)

---

## 5. Wildcard Resource Usage Assessment

| Service | Wildcard? | Justification | Risk |
|---|---|---|---|
| GuardDuty (13 actions) | `Resource: "*"` | GuardDuty APIs do not support resource-level permissions for most operations | Low |
| KMS (4 actions) | `Resource: "*"` | `kms:CreateKey` requires `*`; others could be scoped after key creation | Low |
| Organizations (5 read actions) | `Resource: "*"` | Organization-level read operations require `*` | Low |
| CloudFormation (1 action) | `Resource: "*"` | `ListStackInstances` requires `*` for StackSet operations | Low |
| STS (1 action) | `Resource: "arn:...:role/{Role}"` | ✅ Scoped to specific role name with org condition | — |
| S3 (6 actions) | Specific bucket ARN | ✅ Properly scoped | — |
| Organizations (3 actions) | Specific account/OU ARNs | ✅ Properly scoped | — |

---

## 6. Sensitive Data Handling

| Data Type | How Handled | Risk |
|---|---|---|
| AWS Account IDs | Logged in `logger.info/warning` statements | Low — Not PII, but reveals organization structure |
| IAM Role ARNs | Constructed and used in API calls, not logged directly | Low |
| Temporary credentials | Used in memory only (boto3 Session), not persisted | ✅ Secure |
| KMS Key ARNs | Returned from functions, used in API calls | Low |
| Organization structure | Discovered via API, logged as region lists | Low |

---

## 7. IAM Role DeletionPolicy Analysis

```yaml
LambdaRoleEnableGuardDuty:
  Type: AWS::IAM::Role
  DeletionPolicy: Retain
  UpdateReplacePolicy: Retain
```

**Assessment:** ⚠️ This means the IAM role will **not** be deleted when the CloudFormation stack is deleted. This is a deliberate choice to prevent permission issues during the Lambda's delete operations, but:
- **Pro:** Ensures the Lambda can still execute during stack deletion
- **Con:** Orphaned IAM roles accumulate if the stack is deleted and recreated
- **Recommendation:** Consider manual cleanup procedure documentation

---

## Security Pattern Summary

| Pattern | Implemented | Quality |
|---|---|---|
| Confused Deputy Protection (S3) | ✅ | Excellent |
| HTTPS Enforcement (S3) | ✅ | Excellent |
| KMS Encryption Enforcement | ✅ | Excellent |
| KMS Key Rotation | ✅ | Excellent |
| Organization-Scoped STS | ✅ | Excellent |
| Named Session for Audit | ✅ | Good |
| Least-Privilege IAM | ⚠️ | Good (wildcards where necessary) |
| Input Validation | ⚠️ | Partial (CloudFormation params only) |
| Secrets Management | ✅ | Good (env vars, no hardcoded) |

---

## Related Documentation

- [Code Metrics](code-metrics.md)
- [Complexity Analysis](complexity-analysis.md)
- [Architecture Patterns](../architecture/patterns.md)
- [Dependencies](../architecture/dependencies.md)
