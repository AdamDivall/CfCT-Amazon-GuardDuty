> ⚠️ **Early Access**: Behavior documentation is in early access. Please review critically.

# Decision Logic — CfCT-Amazon-GuardDuty

> **Source:** [`lambda/index.py`](../../lambda/index.py)

This document catalogs all decision points (branching logic) found in the application code.

---

## Decision Point 1: Event Routing in `lambda_handler()` (Lines 49–76)

```
event received
    │
    ├── 'RequestType' in event? ──► YES (CloudFormation path)
    │       │
    │       ├── RequestType == 'Create' or 'Update'?
    │       │       └── YES → _enable_guardduty_workflow()
    │       │
    │       ├── RequestType == 'Delete'?
    │       │       └── YES → disable_guardduty_member() → disable_guardduty_master()
    │       │
    │       └── Send cfnresponse (SUCCESS or FAILED)
    │
    └── 'RequestType' NOT in event ──► (EventBridge path)
            └── _enable_guardduty_workflow()
```

---

## Decision Point 2: Region Filtering in `_enable_guardduty_workflow()` (Line 36)

```
for each control_tower_region:
    │
    └── region in guardduty_regions?
            ├── YES → enable_guardduty_master(region) → enable_guardduty_member(...)
            └── NO  → skip region (not GuardDuty-supported)
```

---

## Decision Point 3: Region Skip Logic in `_enable_guardduty_workflow()` (Lines 37–38)

```
enable_guardduty_master(region) returns skipregion
    │
    ├── skipregion == True  → continue (skip to next region)
    └── skipregion == False → enable_guardduty_member(...)
```

---

## Decision Point 4: Detector Existence in `enable_guardduty_master()` (Lines 336–343)

```
list_detectors() returns DetectorIds
    │
    ├── len(DetectorIds) > 0 → log "already enabled", skip creation
    └── len(DetectorIds) == 0 → create_detector(Enable=True)
```

---

## Decision Point 5: Delegated Admin Check in `enable_guardduty_master()` (Lines 349–362)

```
list_organization_admin_accounts() returns AdminAccounts
    │
    ├── skipregion == True → return True (skip entire region)
    │
    ├── AdminAccounts exists AND AdminAccounts[0].AdminAccountId == guardduty_master_account_id
    │       └── log "already delegated", no action needed
    │
    └── Otherwise
            └── enable_organization_admin_account(AdminAccountId=guardduty_master_account_id)
```

---

## Decision Point 6: S3 Bucket Region-Aware Creation in `create_s3_destination()` (Lines 152–158)

```
bucket_region value
    │
    ├── bucket_region == 'us-east-1'
    │       └── create_bucket(Bucket=bucket_name)  [no LocationConstraint]
    │
    └── bucket_region != 'us-east-1'
            └── create_bucket(Bucket=bucket_name, CreateBucketConfiguration={'LocationConstraint': bucket_region})
```

---

## Decision Point 7: Bucket Already Exists in `create_s3_destination()` (Lines 159–163)

```
create_bucket() raises ClientError
    │
    ├── Error Code == 'BucketAlreadyOwnedByYou'
    │       ├── log "bucket already exists"
    │       ├── if kms_key_arn is empty → create_kms_key()
    │       └── continue with existing bucket
    │
    └── Other Error Code → re-raise exception
```

---

## Decision Point 8: KMS Key Existence in `create_kms_key()` (Lines 271–322)

```
describe_key(KeyId='alias/ControlTowerGuardduty')
    │
    ├── Key found → return existing key ARN
    │
    └── NotFoundException raised
            └── create_key() → create_alias() → enable_key_rotation() → return new key ARN
```

---

## Decision Point 9: Publishing Destination in `enable_guardduty_member()` (Lines 390–405)

```
list_publishing_destinations() returns Destinations
    │
    ├── Destinations is empty
    │       └── create_publishing_destination(...)
    │
    └── Destinations has entries
            └── update_publishing_destination(DestinationId=Destinations[0].DestinationId, ...)
```

---

## Decision Point 10: Member Account Filtering in `enable_guardduty_member()` (Line 434)

```
for each account in accounts:
    │
    ├── account.Id == guardduty_master_account_id → skip (do not enroll admin as member)
    └── account.Id != guardduty_master_account_id → add to enrollment list
```

---

## Decision Point 11: Account Status Filtering in `get_all_accounts()` (Lines 128–129)

```
for each account in organization:
    │
    ├── account.Status == 'ACTIVE' → include in results
    └── account.Status != 'ACTIVE' → exclude (suspended/pending deletion)
```

---

## Decision Point 12: Control Tower StackSet Fallback in `get_control_tower_regions()` (Lines 95–97)

```
list_stack_instances(StackSetName="AWSControlTowerBP-BASELINE-CLOUDWATCH")
    │
    ├── Success → collect regions from stack summaries
    └── ClientError → fallback to {'us-east-1', 'eu-west-2'}
```

---

## Decision Point 13: Member Detector Deletion in `disable_guardduty_member()` (Lines 491–497)

```
for each account:
    assume_role() → list_detectors()
    │
    ├── DetectorIds has entries → delete_detector(DetectorIds[0])
    └── DetectorIds is empty → no action (GuardDuty not enabled)
```

---

## Related Documentation

- [Business Logic](business-logic.md)
- [Workflows](workflows.md)
- [Error Handling](error-handling.md)
- [Architecture Patterns](../architecture/patterns.md)
