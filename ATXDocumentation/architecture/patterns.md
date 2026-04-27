# Architecture Patterns — CfCT-Amazon-GuardDuty

> **Sources:** [`lambda/index.py`](../../lambda/index.py) | [`enable-guardduty.yaml`](../../enable-guardduty.yaml)

---

## Design Patterns Identified

### 1. Event-Driven Architecture
**Where:** Lambda function triggered by CloudFormation Custom Resource and EventBridge Rule
**Implementation:** `lambda_handler()` (Line 43) routes events based on presence/absence of `RequestType`
**Benefit:** Decoupled, reactive system that responds to lifecycle events without polling

### 2. Cross-Account Role Assumption (Assume Role Pattern)
**Where:** `assume_role()` (Line 103), used throughout
**Implementation:** STS `AssumeRole` with dynamic partition resolution
**Benefit:** Enables multi-account operations from a single Lambda function without deploying code to each account
**Security:** Scoped by Organization ID condition on the IAM policy

### 3. CloudFormation Custom Resource Pattern
**Where:** `CustomResourceEnableGuardDuty` → `lambda_handler()` with cfnresponse
**Implementation:** CloudFormation triggers Lambda; Lambda signals back with SUCCESS/FAILED
**Benefit:** Extends CloudFormation capabilities beyond native resource types

### 4. Idempotent Operations Pattern
**Where:** Multiple functions
- S3 bucket: handles `BucketAlreadyOwnedByYou` (Line 160)
- KMS key: checks alias before creation (Line 271)
- GuardDuty detector: checks existing detectors (Line 334)
- Delegated admin: checks existing admin (Line 350)
- Publishing destination: creates or updates (Lines 392–404)

**Benefit:** Safe to re-run the entire workflow; handles pre-existing state gracefully

### 5. Batch Processing (Chunking Pattern)
**Where:** `chunks()` (Line 458), used in `enable_guardduty_member()` (Lines 441, 447)
**Implementation:** Generator that yields 50-item sublists
**Benefit:** Respects AWS API limits for `create_members` and `update_member_detectors`

### 6. Multi-Region Orchestration Pattern
**Where:** `_enable_guardduty_workflow()` (Line 25), `lambda_handler()` delete path (Lines 59–60)
**Implementation:** Iterates over Control Tower governed regions, executing per-region operations
**Benefit:** Single Lambda invocation handles all regions without per-region deployment

### 7. Delegated Admin Pattern
**Where:** `enable_guardduty_master()` (Line 327)
**Implementation:** Management Account delegates GuardDuty administration to a designated Security Account
**Benefit:** Separates security operations from account management per AWS best practices

### 8. Centralized Logging Pattern
**Where:** `create_s3_destination()` (Line 134)
**Implementation:** Single S3 bucket in Log Archive Account collects findings from all regions/accounts
**Benefit:** Centralized visibility, simplified compliance, single point for log retention

### 9. Dynamic Partition Resolution
**Where:** `get_partition()` (Line 19)
**Implementation:** Resolves `aws`, `aws-cn`, `aws-us-gov` from STS caller identity ARN
**Benefit:** Multi-partition support without hardcoding; works in GovCloud and China regions

### 10. Graceful Degradation Pattern
**Where:** Error handling throughout (see [Error Handling](../behavior/error-handling.md))
**Implementation:** Region failures don't halt other regions; member failures don't halt other members
**Benefit:** Maximizes coverage even when individual operations fail

---

## Anti-Patterns Identified

### 1. No Dependency Management ⚠️ (Medium Risk)
**Issue:** No `requirements.txt`, `Pipfile`, `pyproject.toml`, or any dependency specification
**Impact:** Cannot reproduce exact build; version drift risk; no audit trail for dependencies
**Recommendation:** Add `requirements.txt` with pinned versions for `boto3` and `cfnresponse`

### 2. Hardcoded Fallback Regions ⚠️ (Medium Risk)
**Where:** `get_control_tower_regions()` Line 97 — `{'us-east-1', 'eu-west-2'}`
**Issue:** When Control Tower StackSet lookup fails, falls back to hardcoded regions that may not match the actual deployment
**Impact:** Could enable GuardDuty in wrong regions or miss actual governed regions
**Recommendation:** Make fallback regions configurable via environment variable, or fail explicitly

### 3. No Retry Logic Beyond SDK Defaults ⚠️ (Low Risk)
**Issue:** No custom retry configuration; relies entirely on boto3's built-in retry behavior
**Impact:** Transient API failures could cause unnecessary region skips or cfnresponse failures
**Recommendation:** Add custom retry configuration for critical operations like `create_members`

### 4. Monolithic Lambda Function ⚠️ (Low Risk)
**Issue:** All 605 lines and 13 functions in a single file; all business logic in one Lambda
**Impact:** As functionality grows, the single function becomes harder to test and maintain
**Recommendation:** Consider splitting into separate modules (s3_utils, kms_utils, guardduty_utils) or using Step Functions for orchestration

### 5. No Infrastructure-as-Code Testing ⚠️ (Low Risk)
**Issue:** No cfn-lint, cfn-nag, or template validation
**Impact:** CloudFormation template errors discovered only at deployment time
**Recommendation:** Add cfn-lint and cfn-nag to CI/CD pipeline

### 6. Inconsistent Error Propagation ⚠️ (Low Risk)
**Where:** `disable_guardduty_master()` (Line 463) catches errors but may report SUCCESS
**Issue:** Delete operation can report SUCCESS to CloudFormation even if admin disablement failed
**Impact:** Stack may appear deleted cleanly when GuardDuty admin delegation persists
**Recommendation:** Propagate critical errors to the cfnresponse handler

---

## Pattern Summary

| Pattern | Category | Quality |
|---|---|---|
| Event-Driven Architecture | Architecture | ✅ Well-implemented |
| Cross-Account Role Assumption | Security | ✅ Well-implemented |
| CloudFormation Custom Resource | Integration | ✅ Well-implemented |
| Idempotent Operations | Reliability | ✅ Well-implemented |
| Batch Processing | Scalability | ✅ Well-implemented |
| Multi-Region Orchestration | Operations | ✅ Well-implemented |
| Delegated Admin | Security | ✅ Well-implemented |
| Centralized Logging | Compliance | ✅ Well-implemented |
| Dynamic Partition Resolution | Portability | ✅ Well-implemented |
| Graceful Degradation | Reliability | ✅ Well-implemented |
| No Dependency Management | Build | ⚠️ Anti-pattern |
| Hardcoded Fallback Regions | Configuration | ⚠️ Anti-pattern |
| No Retry Logic | Reliability | ⚠️ Anti-pattern |
| Monolithic Lambda | Maintainability | ⚠️ Anti-pattern |

---

## Related Documentation

- [System Overview](system-overview.md)
- [Components](components.md)
- [Technical Debt Report](../technical-debt-report.md)
- [Business Logic](../behavior/business-logic.md)
- [Error Handling](../behavior/error-handling.md)
