# Complexity Analysis

> **Related**: [Code Metrics](./code-metrics.md) | [Dependency Analysis](./dependency-analysis.md) | [Tech Debt](./tech-debt.md) | [Program Structure](../reference/program-structure.md)

## Overview

This document provides a detailed complexity analysis of the CfCT Amazon GuardDuty codebase, covering cyclomatic complexity, cognitive complexity, and structural complexity.

---

## Function Complexity Rankings

### 1. `lambda_handler()` — **Highest Complexity**

| Metric | Value |
|---|---|
| Estimated Cyclomatic Complexity | 8-10 |
| Nesting Depth | 4 levels |
| Decision Points | 5 |
| Lines of Code | 78 |
| Exception Handlers | 2 |

**Complexity Drivers**:
- Outer `if 'RequestType' in event` → `if/elif` → `try/except` → `for/if` → function calls
- Two nearly identical code paths (CloudFormation + EventBridge)
- Mixed responsibilities: event routing, region iteration, error handling, cfnresponse

### 2. `create_s3_destination()` — **High Complexity**

| Metric | Value |
|---|---|
| Estimated Cyclomatic Complexity | 5-6 |
| Nesting Depth | 2 levels |
| Decision Points | 3 (region branching) |
| Lines of Code | 97 (longest function) |
| Exception Handlers | 1 |

**Complexity Drivers**:
- 3-way region branching (allowed_regions, EU prefix, default)
- Large inline data structures (bucket policy, encryption config)
- Multiple sequential API calls with configuration
- Cross-account session management

### 3. `enable_guardduty_member()` — **Medium-High Complexity**

| Metric | Value |
|---|---|
| Estimated Cyclomatic Complexity | 5-6 |
| Nesting Depth | 3 levels |
| Decision Points | 3 |
| Lines of Code | 44+ |
| Exception Handlers | 4 (nested) |

**Complexity Drivers**:
- Nested try/except blocks (outer for members, inner for S3 protection)
- Batch processing with chunks
- Multiple API calls with interdependencies
- Unprocessed account tracking

### 4. `enable_guardduty_master()` — **Medium Complexity**

| Metric | Value |
|---|---|
| Estimated Cyclomatic Complexity | 4-5 |
| Nesting Depth | 2 levels |
| Decision Points | 4 |
| Lines of Code | 36 |
| Exception Handlers | 2 |

**Complexity Drivers**:
- Two separate try/except blocks
- Compound conditional (skipregion, admin account check)
- State management via skipregion flag

### 5. Remaining Functions — **Low Complexity**

| Function | Est. Cyclomatic | Nesting | Notes |
|---|---|---|---|
| `create_kms_key` | 2 | 1 | Simple try/except with early return |
| `disable_guardduty_member` | 3 | 2 | For loop with try/except |
| `get_all_accounts` | 3 | 1 | While loop with pagination |
| `assume_role` | 1 | 0 | Linear flow |
| `get_control_tower_regions` | 2 | 1 | Try/except with fallback |
| `disable_guardduty_master` | 2 | 1 | Try/except only |
| `chunks` | 1 | 1 | Single loop generator |

---

## Structural Complexity

### Coupling Analysis

| Component A | Component B | Coupling Type | Strength |
|---|---|---|---|
| `lambda_handler` | All other functions | Direct calls | **High** — orchestrator pattern |
| `create_s3_destination` | `assume_role` | Direct call | Medium |
| `create_s3_destination` | `create_kms_key` | Direct call | Medium |
| `enable_guardduty_member` | `chunks` | Direct call | Low |
| `disable_guardduty_member` | `assume_role` | Direct call | Medium |
| All functions | Module-level globals | Shared state | **High** — 3 global vars |

### Cohesion Analysis

The `lambda/index.py` module has **low cohesion** — it contains functions addressing multiple unrelated concerns:

1. **Event Routing**: `lambda_handler`
2. **Region Discovery**: `get_control_tower_regions`
3. **Account Management**: `get_all_accounts`
4. **Authentication**: `assume_role`
5. **S3 Management**: `create_s3_destination`
6. **KMS Management**: `create_kms_key`
7. **GuardDuty Management**: `enable_guardduty_master`, `enable_guardduty_member`, `disable_guardduty_master`, `disable_guardduty_member`
8. **Utilities**: `chunks`

**Ideal cohesion**: Each concern should be in its own module (e.g., `auth.py`, `s3.py`, `kms.py`, `guardduty.py`, `utils.py`).

---

## Data Flow Complexity

### Enable Flow Data Dependencies
```
Environment Variables → guardduty_master_account_id, log_archive_account_id, role_to_assume
                          │
                          ▼
assume_role() ──────▶ sts_session (GuardDuty Master)
                          │
                          ├──▶ create_s3_destination(sts_session)
                          │         │
                          │         ├──▶ assume_role() → log_archive_session
                          │         ├──▶ create_kms_key(sts_session, region) → kms_key_arn
                          │         └──▶ returns destination_properties {DestinationArn, KmsKeyArn}
                          │
get_all_accounts() ──▶ accounts[]
                          │
                          └──▶ enable_guardduty_member(sts_session, region, dest_props, accounts)
```

**Key Observation**: Data flows through function parameters rather than shared state (good), except for the 3 module-level globals that are read by multiple functions (less good).

---

## Complexity Reduction Recommendations

| Recommendation | Estimated Complexity Reduction | Effort |
|---|---|---|
| Extract enable logic into shared helper | Reduces `lambda_handler` by ~40% | Low |
| Split into separate modules | Improves cohesion significantly | Moderate |
| Replace broad exceptions with specific types | Reduces hidden complexity | Low |
| Extract inline policies to constants/config | Reduces `create_s3_destination` size | Low |
| Use Step Functions for orchestration | Eliminates nested loop complexity | Significant |
