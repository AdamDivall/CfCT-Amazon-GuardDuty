> ⚠️ **Early Access**: Behavior documentation is in early access. Please review critically.

# Decision Logic

> **Related**: [Business Logic](./business-logic.md) | [Workflows](./workflows.md) | [Error Handling](./error-handling.md) | [Patterns](../architecture/patterns.md)

This document catalogs ALL decision points (branching/conditional logic) found in the application code.

---

## Decision Point 1: Event Source Routing

**Location**: `lambda/index.py`, `lambda_handler()`, line ~28

```
IF 'RequestType' in event:
  ├── YES → CloudFormation Custom Resource event
  │         ├── event['RequestType'] == 'Create' OR 'Update' → Enable flow
  │         └── event['RequestType'] == 'Delete' → Disable flow
  └── NO → EventBridge lifecycle event → Enable flow
```

**Condition**: Presence of `RequestType` key in the event dictionary distinguishes CloudFormation events from EventBridge events.

---

## Decision Point 2: CloudFormation Request Type

**Location**: `lambda/index.py`, `lambda_handler()`, lines ~30, ~55

```
IF event['RequestType'] == 'Create' OR event['RequestType'] == 'Update':
  └── Execute enable GuardDuty flow
ELIF event['RequestType'] == 'Delete':
  └── Execute disable GuardDuty flow
```

**Condition**: String comparison on `event['RequestType']`.

---

## Decision Point 3: Region Filtering (CT ∩ GD)

**Location**: `lambda/index.py`, `lambda_handler()`, lines ~38, ~60, ~79

```
FOR region IN control_tower_regions:
  IF region IN guardduty_regions:
    └── Process this region
  ELSE:
    └── Skip this region (implicit — no else branch)
```

**Condition**: Region must be in BOTH the Control Tower governed set AND the GuardDuty supported set.

---

## Decision Point 4: Skip Region Flag

**Location**: `lambda/index.py`, `lambda_handler()`, lines ~41, ~81

```
skipregion = enable_guardduty_master(region)
IF skipregion:
  └── CONTINUE to next region (skip member configuration)
ELSE:
  └── Proceed with enable_guardduty_member()
```

**Condition**: `enable_guardduty_master()` returns `True` if an exception occurred during detector/admin operations, signaling the region should be skipped.

---

## Decision Point 5: Control Tower Region Discovery Fallback

**Location**: `lambda/index.py`, `get_control_tower_regions()`, lines ~100-106

```
TRY list_stack_instances('AWSControlTowerBP-BASELINE-CLOUDWATCH'):
  └── SUCCESS → Extract regions from stack instances
EXCEPT Exception:
  └── FALLBACK → Use hardcoded set {'us-east-1', 'eu-west-2'}
```

**Condition**: Any exception during StackSet query triggers the fallback.

---

## Decision Point 6: S3 Bucket Region Logic

**Location**: `lambda/index.py`, `create_s3_destination()`, lines ~172-185

```
IF bucket_region IN allowed_regions:
  └── create_bucket with LocationConstraint = bucket_region
ELIF bucket_region.startswith('eu'):
  └── create_bucket with LocationConstraint = 'EU'
ELSE:
  └── create_bucket with NO LocationConstraint (defaults to us-east-1)
```

**Condition**: Three-way branching based on the bucket region value:
- `allowed_regions` contains 24 specific regions (excludes `us-east-1`)
- Any `eu*` region not in the allowed list uses the legacy `'EU'` constraint
- All other regions (effectively `us-east-1`) use default S3 behavior

---

## Decision Point 7: Existing KMS Key Check

**Location**: `lambda/index.py`, `create_kms_key()`, lines ~270-275

```
TRY describe_key('alias/ControlTowerGuardduty'):
  └── KEY EXISTS → Return existing key ARN (short-circuit)
EXCEPT Exception:
  └── KEY NOT FOUND → Create new key, alias, and enable rotation
```

**Condition**: Exception-based control flow — `describe_key` succeeding means key exists.

---

## Decision Point 8: Existing Detector Check

**Location**: `lambda/index.py`, `enable_guardduty_master()`, lines ~330-338

```
detectors = list_detectors()
IF len(detectors['DetectorIds']) > 0:
  └── Detector exists → Log "already enabled", skip creation
ELSE:
  └── No detector → create_detector(Enable=True)
```

**Condition**: Length check on the DetectorIds list.

---

## Decision Point 9: Existing Delegated Admin Check

**Location**: `lambda/index.py`, `enable_guardduty_master()`, lines ~341-350

```
IF skipregion:
  └── Return skipregion=True immediately
ELIF delegated_admin['AdminAccounts'] AND AdminAccounts[0]['AdminAccountId'] == guardduty_master_account_id:
  └── Correct admin already configured → Log and skip
ELSE:
  └── Call enable_organization_admin_account()
```

**Condition**: Compound check — first for skipregion flag, then whether the current delegated admin matches the desired one.

---

## Decision Point 10: Publishing Destination Create vs Update

**Location**: `lambda/index.py`, `enable_guardduty_member()`, lines ~370-385

```
IF NOT publishing_destinations['Destinations']:
  └── No destinations → create_publishing_destination()
ELSE:
  └── Destinations exist → update_publishing_destination() with first destination
```

**Condition**: Empty list check on the Destinations array.

---

## Decision Point 11: Member Account Exclusion

**Location**: `lambda/index.py`, `enable_guardduty_member()`, lines ~395-400

```
FOR account IN accounts:
  IF account['Id'] != guardduty_master_account_id:
    └── Add to member details list
  ELSE:
    └── Skip (don't add GuardDuty master as its own member)
```

**Condition**: Account ID comparison to exclude the delegated admin account from the member list.

---

## Decision Point 12: Unprocessed Accounts Check

**Location**: `lambda/index.py`, `enable_guardduty_member()`, lines ~405-410

```
IF len(unprocessed_accounts) > 0:
  └── Append to failed_accounts list
```

```
IF len(s3_unprocessed_accounts) > 0:
  └── Extend s3_failed_accounts list
```

**Condition**: Non-zero length checks for accounts that failed to process.

---

## Decision Point 13: Account Status Filtering

**Location**: `lambda/index.py`, `get_all_accounts()`, lines ~150-153

```
FOR account IN all_accounts:
  IF account['Status'] == 'ACTIVE':
    └── Include in active_accounts list
  ELSE:
    └── Exclude (suspended, pending deletion, etc.)
```

**Condition**: String comparison on account Status field.

---

## Decision Point 14: Pagination Continuation

**Location**: `lambda/index.py`, `get_all_accounts()`, lines ~144-148

```
WHILE True:
  list_accounts(**token_tracker)
  IF 'NextToken' IN member_accounts:
    └── Set token_tracker['NextToken'] and continue loop
  ELSE:
    └── BREAK — all pages retrieved
```

**Condition**: Presence of `NextToken` key in the API response.

---

## Decision Point 15: S3 Bucket Already Exists

**Location**: `lambda/index.py`, `create_s3_destination()`, lines ~187-189

```
TRY create_bucket(...):
  └── Success → Continue with policy/encryption/versioning/logging
EXCEPT Exception:
  └── Print "already exists" → Continue with policy/encryption/versioning/logging
```

**Condition**: Exception-based — any exception during bucket creation is treated as "already exists".
