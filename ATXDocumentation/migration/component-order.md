# Component Migration Order

> **Related**: [Test Specifications](./test-specifications.md) | [Validation Criteria](./validation-criteria.md) | [Technical Debt Report](../technical-debt-report.md) | [Remediation Plan](../technical-debt/remediation-plan.md)

## Overview

This document defines the recommended order for migrating/upgrading components of the CfCT Amazon GuardDuty integration, based on dependency analysis and risk assessment.

---

## Migration Order

### Phase 1: CloudFormation Template Update (Foundation)

**Component**: `enable-guardduty.yaml`
**Priority**: First — all other components depend on the infrastructure definition

| Change | Description | Dependencies |
|---|---|---|
| Update `Runtime: python3.9` to `Runtime: python3.12` | Python runtime upgrade | None (template change only) |
| Consider `arm64` architecture | Cost optimization | Verify Lambda code compatibility |
| Add DLQ configuration | Operational resilience | Create SQS queue resource |
| Add CloudWatch Alarms | Operational monitoring | Create Alarm resources |
| Tighten IAM policy conditions | Security hardening | None |

**Rationale**: The CloudFormation template defines the Lambda runtime and deployment configuration. Runtime changes must be made here first before any code changes can take advantage of new Python features.

### Phase 2: Lambda Function Code Update (Core Logic)

**Component**: `lambda/index.py`
**Priority**: Second — after infrastructure supports the new runtime

| Change | Description | Dependencies |
|---|---|---|
| Replace `DataSources` with `Features` parameter | API migration | boto3 version supporting Features |
| Refactor duplicated enable logic | Code quality | None |
| Improve exception handling | Error management | None |
| Add retry/backoff configuration | Reliability | None |
| Add S3 public access block | Security | None |
| Add input validation | Robustness | None |
| Fix variable scope issue | Bug fix | None |
| Tighten KMS key policy | Security | None |

**Rationale**: Code changes depend on the runtime being updated first (Phase 1). The deprecated API parameter migration should happen alongside or immediately after the runtime upgrade.

### Phase 3: Parameter and Configuration Update (Finalization)

**Component**: `enable-guardduty.json` and deployment configuration
**Priority**: Third — after code and template are updated

| Change | Description | Dependencies |
|---|---|---|
| Update parameter file if needed | Configuration alignment | Phases 1-2 complete |
| Update CfCT `manifest.yaml` | Deployment targeting | Phases 1-2 complete |
| Re-deploy via CfCT | Apply changes | All changes committed |

### Phase 4: Dependency Management (Enhancement)

**Component**: New files (`requirements.txt`, Lambda Layer)
**Priority**: Fourth — enhancement after core migration

| Change | Description | Dependencies |
|---|---|---|
| Create `lambda/requirements.txt` | Pin boto3 version | None |
| Create Lambda Layer (optional) | Shared dependency management | requirements.txt |
| Update `guardduty.zip` build process | Package dependencies | requirements.txt |

---

## Migration Dependency Chain

```
Phase 1: CloudFormation Template
    └── Runtime: python3.12
    └── Infrastructure additions (DLQ, Alarms)
         │
         ▼
Phase 2: Lambda Function Code
    └── Features API migration
    └── Code quality improvements
    └── Security enhancements
         │
         ▼
Phase 3: Parameter/Config Update
    └── Parameter file alignment
    └── CfCT manifest update
    └── Re-deploy
         │
         ▼
Phase 4: Dependency Management
    └── requirements.txt
    └── Lambda Layer (optional)
    └── Build process update
```

---

## Risk Matrix

| Phase | Risk Level | Rollback Strategy |
|---|---|---|
| Phase 1 | **Low** | Revert CloudFormation template; redeploy previous version |
| Phase 2 | **Medium** | Revert Lambda code; redeploy previous zip |
| Phase 3 | **Low** | Revert parameter file; redeploy |
| Phase 4 | **Low** | Remove requirements.txt; use bundled boto3 |
