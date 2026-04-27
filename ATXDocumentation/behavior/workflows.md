> ⚠️ **Early Access**: Behavior documentation is in early access. Please review critically.

# Workflows — CfCT-Amazon-GuardDuty

> **Source:** [`lambda/index.py`](../../lambda/index.py) — Lines 25–83

This document describes the three core application-level workflows. All workflows are triggered through `lambda_handler()` (Line 43) and operate across multiple AWS accounts and regions.

---

## Workflow 1: GuardDuty Enable Workflow (CloudFormation Create/Update)

**Trigger:** CloudFormation Custom Resource with `RequestType` = `Create` or `Update`
**Entry Point:** `lambda_handler()` → `_enable_guardduty_workflow()` (Line 25)

### Steps

1. **Initialize** (Lines 44–47)
   - Get all GuardDuty-available regions from boto3
   - Discover Control Tower governed regions via `get_control_tower_regions()`
   - Assume role into GuardDuty Master Account via `assume_role()`
   - Get all ACTIVE organization accounts via `get_all_accounts()`

2. **Create S3 Destination** (Line 33 → `create_s3_destination()`)
   - Assume role into Log Archive Account
   - Create or reuse S3 bucket (`guardduty-{account_id}-{region}`)
   - Create or retrieve KMS key with alias `alias/ControlTowerGuardduty`
   - Apply bucket policy (confused deputy protection, HTTPS enforcement, encryption enforcement)
   - Configure encryption, versioning, and access logging
   - Return `{DestinationArn, KmsKeyArn}`

3. **Per-Region Enablement Loop** (Lines 35–40)
   - For each Control Tower region that is also a GuardDuty region:
     - **Enable GuardDuty Master** (`enable_guardduty_master()`, Line 327):
       - Create detector in Management Account if not exists
       - Delegate admin to GuardDuty Master Account if not already delegated
       - If error occurs, mark region as skipped
     - **Enable GuardDuty Members** (`enable_guardduty_member()`, Line 376):
       - Configure publishing destination (create or update)
       - Update detector with 6 protection features (S3, EKS, EBS, RDS, Lambda, Runtime)
       - Update organization configuration for auto-enable
       - Enroll all member accounts in chunks of 50
       - Update member detectors with protection features

4. **Signal Success** (Line 68)
   - Send `cfnresponse.SUCCESS` to CloudFormation

### Error Handling
- On `ClientError`: Log exception, send `cfnresponse.FAILED`, return immediately

---

## Workflow 2: GuardDuty Disable Workflow (CloudFormation Delete)

**Trigger:** CloudFormation Custom Resource with `RequestType` = `Delete`
**Entry Point:** `lambda_handler()` (Line 57)

### Steps

1. **Initialize** (Lines 44–47) — Same as Enable workflow

2. **Per-Region Member Disablement** (Lines 59–60)
   - For each Control Tower region that is also a GuardDuty region:
     - **Disable Members** (`disable_guardduty_member()`, Line 477):
       - For each account: assume role, list detectors, delete detector
       - Log each successful disablement
       - Continue on error for individual accounts

3. **Disable Delegated Admin** (Line 61)
   - **Disable Master** (`disable_guardduty_master()`, Line 463):
     - Call `disable_organization_admin_account()` for the GuardDuty master account
     - Note: S3 bucket is intentionally NOT deleted for compliance retention

4. **Signal Success** (Line 68)
   - Send `cfnresponse.SUCCESS` to CloudFormation

### Error Handling
- On `ClientError`: Log exception, send `cfnresponse.FAILED`, return immediately

---

## Workflow 3: New Account Enrollment (EventBridge)

**Trigger:** EventBridge rule `LifeCycleRuleGuardDuty` on `CreateManagedAccount` event
**Entry Point:** `lambda_handler()` (Line 70)

### Steps

1. **Initialize** (Lines 44–47) — Same as Enable workflow

2. **Execute Enable Workflow** (Lines 71–76)
   - Log: "Invoked by Amazon EventBridge Rule"
   - Call `_enable_guardduty_workflow()` with same parameters as the Enable workflow
   - This re-runs the full enablement flow, which is idempotent:
     - Existing buckets are reused
     - Existing KMS keys are retrieved
     - Existing detectors are recognized
     - The new account is enrolled as a member

### Error Handling
- No cfnresponse signaling (not a CloudFormation event)
- Exceptions propagate and are captured by Lambda runtime (logged to CloudWatch)

---

## Workflow Comparison

| Aspect | Enable (Create/Update) | Disable (Delete) | New Account (EventBridge) |
|---|---|---|---|
| Trigger | CloudFormation Custom Resource | CloudFormation Custom Resource | EventBridge Rule |
| Has `RequestType` | ✓ (`Create`/`Update`) | ✓ (`Delete`) | ✗ |
| Creates S3 Bucket | ✓ | ✗ | ✓ (idempotent) |
| Creates KMS Key | ✓ | ✗ | ✓ (idempotent) |
| Enables Detectors | ✓ | ✗ | ✓ (idempotent) |
| Deletes Detectors | ✗ | ✓ | ✗ |
| Sends cfnresponse | ✓ | ✓ | ✗ |
| Deletes S3 Bucket | ✗ | ✗ (intentional) | ✗ |

---

## Related Documentation

- [Business Logic](business-logic.md)
- [Decision Logic](decision-logic.md)
- [Error Handling](error-handling.md)
- [Enable Workflow Sequence Diagram](../diagrams/behavioral/enable-workflow-sequence.md)
- [Disable Workflow Sequence Diagram](../diagrams/behavioral/disable-workflow-sequence.md)
