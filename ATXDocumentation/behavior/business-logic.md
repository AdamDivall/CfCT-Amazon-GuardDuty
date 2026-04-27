> ⚠️ **Early Access**: Behavior documentation is in early access. Please review critically.

# Business Logic — CfCT-Amazon-GuardDuty

> **Source:** [`lambda/index.py`](../../lambda/index.py)

This document describes all block-level business rules for every major function in the application.

---

## 1. Region Filtering Logic (`get_control_tower_regions` + `_enable_guardduty_workflow`)

**Rule:** GuardDuty is only enabled in regions that satisfy BOTH conditions:
1. The region is governed by AWS Control Tower (discovered via StackSet `AWSControlTowerBP-BASELINE-CLOUDWATCH`)
2. The region is supported by Amazon GuardDuty (discovered via `boto3.Session().get_available_regions('guardduty')`)

**Implementation:** Lines 35–36 — `if region in guardduty_regions`

**Rationale** (from `readme.md`):
- Avoids unnecessary costs in unused regions
- Respects SCP region restrictions
- Ensures GuardDuty is only active where Control Tower governance is in place

**Fallback:** If the Control Tower StackSet is not found, defaults to `{'us-east-1', 'eu-west-2'}` (Line 97)

---

## 2. Account Filtering Logic (`get_all_accounts`)

**Rule:** Only AWS accounts with `Status == 'ACTIVE'` are processed.

**Implementation:** Lines 128–129 — `if account['Status'] == 'ACTIVE'`

**Rationale:** Suspended accounts pending deletion should not have GuardDuty configured. This prevents API errors when attempting operations on non-functional accounts.

---

## 3. Delegated Admin Management (`enable_guardduty_master`)

**Rules:**
- If a detector already exists in the Management Account region, skip creation (Lines 336–339)
- If no detector exists, create one with `Enable=True` (Line 341)
- If the delegated admin is already set to the expected account, skip delegation (Lines 350–355)
- If no admin is set or a different admin is set, delegate to the configured account (Lines 358–362)

**Implementation:** Lines 327–373

---

## 4. S3 Bucket Creation Logic (`create_s3_destination`)

**Rules:**
- Bucket naming convention: `guardduty-{account_id}-{region}` (Line 145)
- **Region-aware creation:** For `us-east-1`, do NOT specify `CreateBucketConfiguration`; for all other regions, specify `LocationConstraint` (Lines 152–158)
- **Idempotent handling:** If `BucketAlreadyOwnedByYou` error occurs, reuse the existing bucket (Lines 159–162)
- Access logging destination: `aws-controltower-s3-access-logs-{account_id}-{region}` with prefix `guardduty-logs` (Line 146)

**Security Configuration Applied:**
- Bucket policy with 5 statements (Lines 165–216):
  - `AWSBucketPermissionsCheck` — Allow GuardDuty service to check bucket ACL, list, and get location (with `aws:SourceAccount` condition)
  - `AWSBucketDelivery` — Allow GuardDuty to put objects (with `aws:SourceAccount` condition)
  - `DenyUnencryptedObjectUploads` — Deny objects not using KMS encryption
  - `DenyIncorrectEncryptionHeader` — Deny objects not using the specific KMS key
  - `DenyNonHTTPSAccess` — Deny all non-HTTPS access
- KMS server-side encryption as default (Lines 219–229)
- Versioning enabled (Lines 231–237)
- Access logging enabled (Lines 239–247)

---

## 5. KMS Key Management (`create_kms_key`)

**Rules:**
- Key alias: `alias/ControlTowerGuardduty` (Line 269)
- **Idempotent:** If key alias exists, retrieve and return existing key ARN (Lines 271–273)
- **New key creation:** If alias not found (`NotFoundException`), create new key with policy, alias, and rotation enabled (Lines 274–322)

**KMS Key Policy Statements:**
1. Enable IAM User Permissions — Full `kms:*` for GuardDuty master account root
2. Key Administrators — Admin actions for `AWSControlTowerExecution` role
3. Allow use of key — Encrypt/Decrypt for `guardduty.amazonaws.com`
4. Persistent resources — Grant operations for GuardDuty (with `kms:GrantIsForAWSResource` condition)

**Key rotation** is automatically enabled (Line 320).

---

## 6. GuardDuty Features Configuration (`enable_guardduty_member`)

**Rule:** Six GuardDuty protection features are enabled for both the detector and the organization:

| Feature Name | Description |
|---|---|
| `S3_DATA_EVENTS` | Monitor S3 data plane events |
| `EKS_AUDIT_LOGS` | Monitor EKS cluster audit logs |
| `EBS_MALWARE_PROTECTION` | Scan EBS volumes for malware |
| `RDS_LOGIN_EVENTS` | Monitor RDS login activity |
| `LAMBDA_NETWORK_LOGS` | Monitor Lambda network activity |
| `RUNTIME_MONITORING` | Runtime threat detection |

**Detector Features** (Line 409): Applied with `Status: ENABLED`
**Organization Features** (Line 419): Applied with `AutoEnable: NEW` (only new members)

---

## 7. Batch Processing Logic (`enable_guardduty_member` + `chunks`)

**Rule:** Member accounts are processed in batches of 50 to respect AWS API limits.

**Implementation:**
- `chunks(lst, 50)` generator (Line 458) yields 50-item sublists
- `create_members()` — batched at 50 (Line 441)
- `update_member_detectors()` — batched at 50 (Line 447)

**Unprocessed account handling:** Logged as warnings but do not halt execution (Lines 443, 452)

---

## 8. Publishing Destination Management (`enable_guardduty_member`)

**Rules:**
- If no publishing destinations exist, create a new one (Lines 392–398)
- If a destination already exists, update it with current properties (Lines 399–404)

---

## 9. Member Account Exclusion (`enable_guardduty_member`)

**Rule:** The GuardDuty master account itself is excluded from member enrollment.

**Implementation:** Line 434 — `if account['Id'] != guardduty_master_account_id`

---

## 10. Disable Logic — Intentional S3 Retention (`disable_guardduty_member`)

**Rule:** When disabling GuardDuty, the S3 bucket used as the publishing destination is intentionally NOT deleted.

**Rationale** (from `readme.md`): GuardDuty findings may need to be retained for compliance reasons.

---

## Related Documentation

- [Workflows](workflows.md)
- [Decision Logic](decision-logic.md)
- [Error Handling](error-handling.md)
- [Architecture Patterns](../architecture/patterns.md)
