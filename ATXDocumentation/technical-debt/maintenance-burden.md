# Maintenance Burden — CfCT-Amazon-GuardDuty

---

## Overview

This document identifies areas of the codebase that require disproportionate maintenance attention relative to their size or importance.

---

## 1. Hardcoded Fallback Regions (Medium Severity)

**Location:** `lambda/index.py`, Line 97
```python
control_tower_regions = {'us-east-1', 'eu-west-2'}
```

**Burden:** When the Control Tower StackSet `AWSControlTowerBP-BASELINE-CLOUDWATCH` cannot be found, the function falls back to these two hardcoded regions. This creates maintenance issues because:
- The fallback regions may not match the actual Control Tower deployment
- Adding or removing Control Tower regions requires code changes
- Different customers may have different CT home regions
- No visibility into whether the fallback was triggered unless CloudWatch logs are monitored

**Recommendation:** Make fallback regions configurable via an environment variable (e.g., `FALLBACK_REGIONS`), or fail explicitly and signal `cfnresponse.FAILED` instead of silently degrading.

---

## 2. No Automated Testing (Medium Severity)

**Current State:** Zero test files, zero test frameworks, zero test configurations.

**Burden:**
- Every change requires manual deployment to validate
- No regression protection when modifying business logic
- Cannot safely refactor the monolithic function
- No contract testing for AWS API interactions
- Bug discovery happens only in production

**Recommendation:** Add pytest with moto or stubber for AWS service mocking. Key test scenarios:
- `lambda_handler` routing logic (Create, Update, Delete, EventBridge)
- `get_control_tower_regions` with and without StackSet
- `create_s3_destination` idempotent behavior
- `enable_guardduty_master` delegation logic
- Chunk utility function

---

## 3. No Dependency Management File (Medium Severity)

**Current State:** No `requirements.txt`, `Pipfile`, or `pyproject.toml`.

**Burden:**
- Cannot run `pip install -r requirements.txt` to reproduce environment
- Cannot run dependency vulnerability scanners (Dependabot, Snyk, pip-audit)
- `guardduty.zip` is a pre-built artifact with no documented build process
- Onboarding new developers requires reverse-engineering dependencies from imports

**Recommendation:** Create `requirements.txt` with:
```
boto3>=1.34.0
cfnresponse>=1.1.0
```
Add a `Makefile` or build script to create `guardduty.zip` reproducibly.

---

## 4. Monolithic Lambda Function (Low Severity)

**Current State:** 605 lines, 13 functions, all in `lambda/index.py`.

**Burden:**
- All business logic for S3, KMS, GuardDuty, Organizations, STS, and CloudFormation is in one file
- Function-level unit testing is difficult without importing the entire module
- Shared mutable state via module-level global variables
- Single point of failure — any import error crashes everything

**Recommendation:** Extract into modules:
- `handler.py` — `lambda_handler` and event routing
- `guardduty.py` — GuardDuty enable/disable functions
- `s3.py` — S3 bucket creation and configuration
- `kms.py` — KMS key management
- `utils.py` — `assume_role`, `get_partition`, `chunks`, `get_all_accounts`

---

## 5. No Infrastructure-as-Code Testing (Low Severity)

**Current State:** No cfn-lint, cfn-nag, or automated CloudFormation validation.

**Burden:**
- Template syntax and security errors discovered only at deployment time
- No automated detection of overly permissive IAM policies
- No validation of parameter constraints

**Recommendation:** Add cfn-lint and cfn-nag to a CI/CD pipeline:
```bash
cfn-lint enable-guardduty.yaml
cfn_nag_scan --input-path enable-guardduty.yaml
```

---

## 6. Pre-Built ZIP Artifact (Low Severity)

**Current State:** `guardduty.zip` exists as a committed binary artifact.

**Burden:**
- Binary artifact in source control increases repository size
- No way to verify the ZIP contents match the source code
- No build pipeline to regenerate on code changes
- Must be manually rebuilt and re-uploaded to S3

**Recommendation:** Remove `guardduty.zip` from source control. Add a build script and CI/CD pipeline to generate it from source.

---

## Maintenance Burden Summary

| Area | Severity | Effort to Resolve | Impact of Ignoring |
|---|---|---|---|
| Hardcoded fallback regions | Medium | Low effort | Silent misconfiguration |
| No automated testing | Medium | Significant effort | Increasing regression risk |
| No dependency management | Medium | Low effort | Security and reproducibility risk |
| Monolithic function | Low | Moderate effort | Growing complexity |
| No IaC testing | Low | Low effort | Deployment failures |
| Pre-built ZIP | Low | Low effort | Audit and traceability gaps |

---

## Related Documentation

- [Technical Debt Report](../technical-debt-report.md)
- [Summary](summary.md)
- [Outdated Components](outdated-components.md)
- [Remediation Plan](remediation-plan.md)
