# Code Metrics

> **Related**: [Dependency Analysis](./dependency-analysis.md) | [Security Patterns](./security-patterns.md) | [Tech Debt](./tech-debt.md) | [Program Structure](../reference/program-structure.md)

## Codebase Size

| File | Lines | Language | Purpose |
|---|---|---|---|
| `lambda/index.py` | 399 | Python 3.9 | Lambda function (application logic) |
| `enable-guardduty.yaml` | 157 | YAML (CloudFormation) | Infrastructure template |
| `enable-guardduty.json` | 31 | JSON | Parameter file |
| `readme.md` | ~223 | Markdown | Documentation |
| **Total Source (Code)** | **587** | — | Python + CloudFormation |
| **Total All Files** | **~810** | — | Including docs and params |

## Function Metrics (`lambda/index.py`)

| Function | LOC | Parameters | Cyclomatic Complexity | AWS API Calls |
|---|---|---|---|---|
| `lambda_handler` | 78 | 2 | High (nested if/elif/else + for loops + try/except × 2 paths) | 0 (delegates) |
| `create_s3_destination` | 97 | 1 | Medium (3-way if/elif/else + try/except) | 6 (S3) + 1 (STS) + 1 (KMS via call) |
| `create_kms_key` | 59 | 2 | Low (try/except with early return) | 4 (KMS) |
| `enable_guardduty_member` | 44+ | 4 | Medium (nested try/except + for loops + conditionals) | 7 (GuardDuty) |
| `enable_guardduty_master` | 36 | 1 | Medium (nested if/else + try/except × 2) | 4 (GuardDuty) |
| `disable_guardduty_member` | 25 | 3 | Low (for loop + try/except) | 2 (GuardDuty) + 1 (STS) |
| `assume_role` | 22 | 2 | Low (linear flow) | 1 (STS) |
| `get_all_accounts` | 21 | 0 | Low (while loop + for filter) | 1 (Organizations) |
| `get_control_tower_regions` | 16 | 0 | Low (try/except) | 1 (CloudFormation) |
| `disable_guardduty_master` | 12 | 0 | Low (try/except) | 1 (GuardDuty) |
| `chunks` | 3 | 2 | Minimal (single for loop) | 0 |

## Complexity Analysis

### Highest Complexity: `lambda_handler()`
- **Cyclomatic Complexity**: Estimated 8-10
- **Nesting Depth**: 4 levels (if → try → for → if)
- **Decision Points**: 5 (RequestType check, Create/Update/Delete routing, region filter, skipregion check, EventBridge else)
- **Code Duplication**: Enable flow duplicated between CloudFormation and EventBridge paths

### Second Highest: `create_s3_destination()`
- **Cyclomatic Complexity**: Estimated 5-6
- **Nesting Depth**: 2 levels (try → if/elif/else)
- **Most LOC**: 97 lines — longest function in the codebase

### Third: `enable_guardduty_member()`
- **Cyclomatic Complexity**: Estimated 5-6
- **Nesting Depth**: 3 levels (try → for → try)
- **Complexity drivers**: Nested exception handling, batch processing, unprocessed account tracking

## CloudFormation Template Metrics

| Metric | Value |
|---|---|
| Parameters | 6 |
| Resources | 5 |
| IAM Policy Statements | 7 |
| Parameter Validations | 3 (pattern constraints) |
| Resource Cross-References | 5 (`!Ref`, `!GetAtt`) |
| Conditions | 0 |
| Outputs | 0 |
| Mappings | 0 |

## Code Quality Indicators

| Indicator | Value | Assessment |
|---|---|---|
| Average function length | 35 lines | ✅ Reasonable |
| Max function length | 97 lines (`create_s3_destination`) | ⚠️ Consider splitting |
| Functions with docstrings | 10/11 (91%) | ✅ Well documented |
| Functions without docstrings | 1 (`chunks`) | Minor |
| Import statements | 5 | ✅ Minimal dependencies |
| Module-level global variables | 3 | ⚠️ Could use configuration class |
| Hardcoded values | 4 instances | ⚠️ Should be configurable |
| Exception handlers | 13 | ⚠️ Most are too broad |
| Specific exception handlers | 4 (ClientError) | ✅ Appropriate |
| Broad exception handlers | 7 (Exception) | ⚠️ Should be specific |
| Comments (inline) | ~15 | ✅ Key logic explained |
| Type hints | 0 | ⚠️ No type annotations |
| Unit tests | 0 | ❌ No test files found |

## Dependency Metrics

| Metric | Count |
|---|---|
| External Python imports | 5 |
| AWS services used | 7 |
| Distinct AWS API calls | 28 |
| Cross-account role assumptions | 3 patterns |
| CloudFormation resource types | 5 |
