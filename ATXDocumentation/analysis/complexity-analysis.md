# Complexity Analysis — CfCT-Amazon-GuardDuty

> **Source:** [`lambda/index.py`](../../lambda/index.py)

---

## Function Complexity Rankings

| Rank | Function | Lines | Cyclomatic Complexity | Nesting Depth | Risk |
|---|---|---|---|---|---|
| 1 | `create_s3_destination` | 126 | High | 3 | ⚠️ Highest complexity |
| 2 | `enable_guardduty_member` | 80 | High | 4 | ⚠️ High complexity |
| 3 | `enable_guardduty_master` | 47 | High | 3 | ⚠️ High complexity |
| 4 | `lambda_handler` | 41 | Medium-High | 3 | ⚠️ Moderate complexity |
| 5 | `create_kms_key` | 63 | Medium | 2 | ✅ Manageable |
| 6 | `disable_guardduty_member` | 25 | Medium | 3 | ✅ Manageable |
| 7 | `_enable_guardduty_workflow` | 16 | Medium | 2 | ✅ Simple |
| 8 | `get_control_tower_regions` | 15 | Low | 2 | ✅ Simple |
| 9 | `assume_role` | 16 | Low | 1 | ✅ Simple |
| 10 | `get_all_accounts` | 11 | Low | 2 | ✅ Simple |
| 11 | `disable_guardduty_master` | 12 | Low | 2 | ✅ Simple |
| 12 | `get_partition` | 4 | Low | 1 | ✅ Trivial |
| 13 | `chunks` | 3 | Low | 1 | ✅ Trivial |

---

## Detailed Analysis of High-Complexity Functions

### 1. `create_s3_destination()` — Highest Complexity (126 lines)

**Complexity Drivers:**
- Multiple sequential AWS API operations (S3 create, policy, encryption, versioning, logging)
- Error handling with specific error code branching (`BucketAlreadyOwnedByYou`)
- Region-aware conditional logic (`us-east-1` vs others)
- Large inline data structures (5-statement bucket policy ~50 lines)
- KMS key creation delegation
- Multiple session management (log archive session, region session)

**Decision Points:**
1. `bucket_region == 'us-east-1'` → different `create_bucket` call
2. `ClientError` with `BucketAlreadyOwnedByYou` → reuse bucket
3. `not kms_key_arn` after bucket exists → create key

**Nesting:** `try → except → if → if` (3 levels)

**Refactoring Opportunity:** Extract bucket policy construction into a separate function. Extract bucket configuration (encryption, versioning, logging) into a helper.

---

### 2. `enable_guardduty_member()` — High Complexity (80 lines)

**Complexity Drivers:**
- Multiple distinct operations (publishing, features, org config, member enrollment)
- Nested loops (accounts loop inside chunks loop)
- Nested try/except blocks (2 levels)
- Large inline data structures (feature lists)
- Unprocessed account tracking

**Decision Points:**
1. Publishing destinations empty → create; else → update
2. Per-batch member creation with unprocessed account warnings
3. Per-batch feature update with inner try/except
4. Account filtering (exclude master account)

**Nesting:** `try → for → try → if` (4 levels — deepest in the file)

**Refactoring Opportunity:** Split into separate functions: `configure_publishing_destination()`, `configure_detector_features()`, `enroll_members()`.

---

### 3. `enable_guardduty_master()` — High Complexity (47 lines)

**Complexity Drivers:**
- Multiple sequential checks (detectors, admin accounts)
- Two separate try/except blocks
- Boolean return value controlling outer loop flow
- Multiple conditional branches in admin delegation logic

**Decision Points:**
1. Detector exists? → skip creation
2. `skipregion`? → return early
3. Admin already delegated to correct account? → skip
4. Otherwise → delegate admin

**Nesting:** `try → if → elif` (3 levels)

---

### 4. `lambda_handler()` — Medium-High Complexity (41 lines)

**Complexity Drivers:**
- Primary routing logic for all invocation paths
- Three distinct execution branches (Create/Update, Delete, EventBridge)
- cfnresponse signaling with error handling

**Decision Points:**
1. `'RequestType' in event?` → CloudFormation vs EventBridge
2. `RequestType in ('Create', 'Update')` → enable path
3. `RequestType == 'Delete'` → disable path
4. Error handling in each branch

**Nesting:** `if → if → try → except` (3 levels)

---

## Loop Complexity

| Loop | Location | Iteration Variable | Inner Operations | Estimated Iterations |
|---|---|---|---|---|
| Region loop | `_enable_guardduty_workflow` L35 | `control_tower_regions` | `enable_guardduty_master` + `enable_guardduty_member` | ~5-15 regions |
| Account pagination | `get_all_accounts` L127 | `page['Accounts']` | Filter ACTIVE accounts | Variable (10-1000s) |
| StackSet pagination | `get_control_tower_regions` L93 | `page['Summaries']` | Collect regions | ~5-15 stacks |
| Chunks loop (create) | `enable_guardduty_member` L441 | `chunks(details, 50)` | `create_members` per batch | Accounts/50 |
| Chunks loop (update) | `enable_guardduty_member` L447 | `chunks(all_account_ids, 50)` | `update_member_detectors` per batch | Accounts/50 |
| Member disable loop | `disable_guardduty_member` L489 | `accounts` | `assume_role` + `delete_detector` per account | All accounts × regions |
| Region delete loop | `lambda_handler` L59 | `control_tower_regions` | `disable_guardduty_member` per region | ~5-15 regions |

**Highest Loop Concern:** The disable path iterates over ALL accounts × ALL regions, calling `assume_role` for each account in each region. For large organizations (100+ accounts, 10+ regions), this could be very slow within the 600-second Lambda timeout.

---

## Error Handling Complexity

| Function | try/except Blocks | Error Types Handled | Nesting |
|---|---|---|---|
| `lambda_handler` | 2 | `ClientError` | Level 2 |
| `get_control_tower_regions` | 1 | `ClientError` | Level 1 |
| `create_s3_destination` | 1 | `ClientError` (with code check) | Level 2 |
| `create_kms_key` | 1 | `NotFoundException` | Level 1 |
| `enable_guardduty_master` | 2 | `ClientError` | Level 1 |
| `enable_guardduty_member` | 3 | `ClientError` | Level 2 |
| `disable_guardduty_master` | 1 | `ClientError` | Level 1 |
| `disable_guardduty_member` | 2 | `ClientError` | Level 2 |
| **Total** | **13** | | |

---

## Related Documentation

- [Code Metrics](code-metrics.md)
- [Security Patterns](security-patterns.md)
- [Architecture Patterns](../architecture/patterns.md)
- [Business Logic](../behavior/business-logic.md)
