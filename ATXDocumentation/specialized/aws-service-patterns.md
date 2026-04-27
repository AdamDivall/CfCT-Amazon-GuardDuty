# AWS Service Orchestration Patterns — CfCT-Amazon-GuardDuty

> **Source:** [`lambda/index.py`](../../lambda/index.py)

---

## Multi-Account Service Orchestration

This solution demonstrates several patterns for orchestrating AWS services across multiple accounts from a single Lambda function in the Management Account.

---

## Pattern 1: Hub-and-Spoke Account Access

```
Management Account (Hub)
    │
    ├──► GuardDuty Master Account (Spoke 1)
    │        └── GuardDuty delegated admin + KMS key
    │
    ├──► Log Archive Account (Spoke 2)
    │        └── S3 bucket for centralized findings
    │
    └──► Member Accounts (Spoke N)
             └── GuardDuty detectors (disable path only)
```

**Key:** All cross-account access is via `STS AssumeRole` using the `AWSControlTowerExecution` role, which is pre-provisioned by Control Tower.

---

## Pattern 2: Delegated Admin with Organization Configuration

```
1. Management Account enables GuardDuty detector
2. Management Account delegates admin to Security Account
3. Security Account (as delegated admin) configures:
   - Publishing destination
   - Protection features (6 features)
   - Organization auto-enable settings
   - Member enrollment
```

This two-step pattern separates the delegation (Management Account) from the configuration (Delegated Admin), following AWS best practices.

---

## Pattern 3: Region-Aware Service Deployment

```python
guardduty_regions = boto3.Session().get_available_regions('guardduty')
control_tower_regions = get_control_tower_regions()

for region in control_tower_regions:
    if region in guardduty_regions:
        # Deploy to this region
```

**Key:** The intersection of "available service regions" and "governed regions" ensures:
- No deployment to regions where the service isn't available
- No deployment to regions not governed by Control Tower
- Cost optimization by limiting to necessary regions

---

## Pattern 4: Idempotent Multi-Account Operations

Each operation in the solution is designed to be re-runnable:

| Operation | Idempotency Mechanism |
|---|---|
| S3 bucket creation | Catches `BucketAlreadyOwnedByYou` |
| KMS key creation | Checks alias before creating |
| GuardDuty detector | Checks `list_detectors()` before creating |
| Delegated admin | Checks `list_organization_admin_accounts()` |
| Publishing destination | Creates if empty, updates if exists |
| Member enrollment | `create_members` is idempotent for existing members |

---

## Pattern 5: Batch Processing with API Limits

```python
for batch in chunks(details, 50):
    response = client.create_members(
        DetectorId=detector_id,
        AccountDetails=batch
    )
```

GuardDuty's `create_members` and `update_member_detectors` APIs have batch limits. The `chunks()` utility generator ensures compliance while processing all accounts.

---

## Pattern 6: Centralized Security Findings

```
Member Accounts → GuardDuty Service → S3 Bucket (Log Archive Account)
                                          │
                                          ├── KMS Encrypted
                                          ├── Versioned
                                          ├── Access Logged
                                          └── Policy Enforced
```

All findings from all accounts and regions flow to a single S3 bucket, enabling centralized security monitoring and compliance.

---

## Related Documentation

- [Infrastructure Deployment](infrastructure-deployment.md)
- [Architecture Patterns](../architecture/patterns.md)
- [Security Patterns](../analysis/security-patterns.md)
- [Business Logic](../behavior/business-logic.md)
