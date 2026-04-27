# Technical Debt Report — CfCT-Amazon-GuardDuty

## 🎯 AWS Transformation Recommendation

### **RECOMMENDED TRANSFORMATIONS: None**

This codebase is a Python 3.12 Lambda function using boto3 (AWS SDK v3). The runtime and SDK are already current. No AWS-managed transformation applies: the project does not use Java, Node.js, Angular, Vue.js, boto2, or outdated Python versions (3.8/3.9). The recommended next steps are to address the technical debt items identified below, focusing on dependency management, testing, and code maintainability.

---

## Executive Summary

The CfCT-Amazon-GuardDuty project is a well-architected, relatively small (~804 lines) serverless solution with a current Python 3.12 runtime. The overall technical debt is **Low to Medium** severity. The project has no EOL or deprecated runtimes/frameworks. The primary concerns are around **dependency management**, **testing**, and **maintainability** practices rather than outdated technology.

---

## Prioritized Findings

### Priority 1: EOL/Deprecated Runtimes and Frameworks — ✅ No Issues

| Component | Current | Status | Severity |
|---|---|---|---|
| Python Runtime | 3.12 | ✅ Supported and current | — |
| boto3 SDK | v3 (latest generation) | ✅ Current | — |
| CloudFormation Template | Format 2010-09-09 | ✅ Current (only format version) | — |

**No EOL or deprecated runtimes/frameworks were identified.** This is a positive finding.

---

### Priority 2: Outdated Dependencies — ⚠️ Medium Risk

| # | Finding | Severity | Details |
|---|---|---|---|
| TD-1 | **No dependency management file** | **Medium** | No `requirements.txt`, `Pipfile`, or `pyproject.toml` exists. Dependency versions for `boto3` and `cfnresponse` are not pinned, creating reproducibility and audit risks. |
| TD-2 | **Unpinned boto3 version** | **Medium** | Lambda runtime provides boto3, but the version varies as AWS updates it. No control over which version is used at runtime. |
| TD-3 | **Unpinned cfnresponse version** | **Medium** | The `cfnresponse` library is bundled in `guardduty.zip` with no documented version, making it impossible to track or audit. |

---

### Priority 3: Code Quality and Architectural Issues — ⚠️ Low to Medium Risk

| # | Finding | Severity | Details |
|---|---|---|---|
| TD-4 | **Hardcoded fallback regions** | **Medium** | `get_control_tower_regions()` falls back to `{'us-east-1', 'eu-west-2'}` on error. These regions may not match actual deployment. |
| TD-5 | **No automated testing** | **Medium** | No unit tests, integration tests, or test framework present in the repository. |
| TD-6 | **Monolithic Lambda function** | **Low** | All 605 lines and 13 functions in a single file. Functional for current size but limits testability. |
| TD-7 | **No IaC validation** | **Low** | No cfn-lint, cfn-nag, or template validation in the repository. |
| TD-8 | **No retry logic** | **Low** | Relies entirely on boto3 default retry behavior. No custom retry for critical multi-account operations. |
| TD-9 | **Inconsistent error propagation** | **Low** | Some error handlers (e.g., `disable_guardduty_master`) catch errors silently, potentially reporting SUCCESS to CloudFormation when operations failed. |
| TD-10 | **IAM wildcard resources** | **Low** | GuardDuty, KMS, and Organizations IAM policy statements use `Resource: "*"`. This is acceptable for these services but could be tightened. |

---

## Severity Distribution

| Severity | Count | Categories |
|---|---|---|
| **High** | 0 | — |
| **Medium** | 5 | Dependency management (3), hardcoded config (1), no testing (1) |
| **Low** | 5 | Code structure (1), IaC validation (1), retry logic (1), error handling (1), IAM scope (1) |

---

## Navigation

- **Detailed Analysis:** [Technical Debt Summary](technical-debt/summary.md)
- **Outdated Components:** [Outdated Components](technical-debt/outdated-components.md)
- **Maintenance Burden:** [Maintenance Burden](technical-debt/maintenance-burden.md)
- **Remediation Plan:** [Remediation Plan](technical-debt/remediation-plan.md)
- **Full Technical Debt Assessment:** [Analysis: Tech Debt](analysis/tech-debt.md)
- **Architecture Patterns & Anti-Patterns:** [Patterns](architecture/patterns.md)
