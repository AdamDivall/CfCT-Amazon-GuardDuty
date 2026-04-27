# Code Metrics — CfCT-Amazon-GuardDuty

> **Source:** [`lambda/index.py`](../../lambda/index.py) | [`enable-guardduty.yaml`](../../enable-guardduty.yaml)

---

## Summary Metrics

| Metric | Value |
|---|---|
| **Total Lines of Code** | 804 (Python + YAML + JSON) |
| **Total Source Files** | 3 (code/config) + 2 (docs/diagrams) |
| **Primary Language** | Python 3.12 |
| **Function Count** | 13 (in index.py) |
| **CloudFormation Resources** | 6 |
| **CloudFormation Parameters** | 6 |
| **AWS Services Integrated** | 9+ |

---

## Lines of Code Breakdown

| File | Lines | Type | Role |
|---|---|---|---|
| `lambda/index.py` | 605 | Python | Application logic |
| `enable-guardduty.yaml` | 174 | CloudFormation | Infrastructure definition |
| `enable-guardduty.json` | 25 | JSON | Parameter configuration |
| `readme.md` | 96 | Markdown | Documentation |
| **Total** | **900** | | |

---

## Function-Level Metrics (`lambda/index.py`)

| Function | Start Line | End Line | Lines | Parameters | Return Type | Complexity |
|---|---|---|---|---|---|---|
| `get_partition` | 19 | 22 | 4 | 0 | `str` | Low |
| `_enable_guardduty_workflow` | 25 | 40 | 16 | 4 | `None` | Medium |
| `lambda_handler` | 43 | 83 | 41 | 2 | `None` | High |
| `get_control_tower_regions` | 86 | 100 | 15 | 0 | `list[str]` | Medium |
| `assume_role` | 103 | 118 | 16 | 2 | `boto3.Session` | Low |
| `get_all_accounts` | 121 | 131 | 11 | 0 | `list[dict[str, Any]]` | Low |
| `create_s3_destination` | 134 | 259 | 126 | 1 | `dict[str, str]` | High |
| `create_kms_key` | 262 | 324 | 63 | 2 | `str` | Medium |
| `enable_guardduty_master` | 327 | 373 | 47 | 1 | `bool` | High |
| `enable_guardduty_member` | 376 | 455 | 80 | 4 | `None` | High |
| `chunks` | 458 | 460 | 3 | 2 | `Generator` | Low |
| `disable_guardduty_master` | 463 | 474 | 12 | 0 | `None` | Low |
| `disable_guardduty_member` | 477 | 501 | 25 | 3 | `None` | Medium |

---

## Code Quality Indicators

| Indicator | Value | Assessment |
|---|---|---|
| **Type Annotations** | All function signatures | ✅ Excellent |
| **Docstrings** | All 13 functions | ✅ Excellent |
| **Error Handling** | 14 try/except blocks | ✅ Comprehensive |
| **Logging** | 25+ log statements | ✅ Good observability |
| **Constants** | 3 module-level globals | ✅ Appropriate |
| **Magic Numbers** | 1 (chunk size 50) | ⚠️ Should be named constant |
| **Test Files** | 0 | ❌ No testing |
| **Configuration Files** | 0 (no requirements.txt) | ❌ No dependency management |

---

## CloudFormation Metrics

| Metric | Value |
|---|---|
| Resources | 6 |
| Parameters | 6 |
| Intrinsic Functions Used | `!GetAtt`, `!Ref`, `!Sub` |
| Conditions | 0 |
| Outputs | 0 |
| Mappings | 0 |
| IAM Policy Statements | 7 |
| Deletion Policies | 1 (`Retain` on IAM Role) |

---

## AWS Service Integration Count

| # | Service | Operations Used |
|---|---|---|
| 1 | Amazon GuardDuty | 13 operations |
| 2 | Amazon S3 | 5 operations |
| 3 | AWS KMS | 4 operations |
| 4 | AWS STS | 2 operations |
| 5 | AWS Organizations | 1 operation |
| 6 | AWS CloudFormation | 1 operation |
| 7 | Amazon EventBridge | (declarative trigger) |
| 8 | Amazon CloudWatch Logs | (via Lambda logging) |
| 9 | AWS IAM | (declarative in CFN) |

**Total unique AWS API operations:** 26

---

## Code-to-Documentation Ratio

| Type | Lines |
|---|---|
| Source Code | 804 |
| Inline Documentation (docstrings + comments) | ~60 |
| README | 96 |
| **Ratio (code:docs)** | **~5:1** |

---

## Related Documentation

- [Complexity Analysis](complexity-analysis.md)
- [Security Patterns](security-patterns.md)
- [Program Structure](../reference/program-structure.md)
