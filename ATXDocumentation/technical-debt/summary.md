# Technical Debt Summary

> **Related**: [Technical Debt Report (Root)](../technical-debt-report.md) | [Outdated Components](./outdated-components.md) | [Maintenance Burden](./maintenance-burden.md) | [Remediation Plan](./remediation-plan.md)

## Overview

The CfCT Amazon GuardDuty integration carries technical debt across four primary dimensions. This document summarizes all findings organized by severity and priority.

## Debt Distribution by Severity

| Severity | Count | Categories |
|---|---|---|
| **High** | 2 | Python 3.9 EOL, Deprecated GuardDuty API Parameters |
| **Medium** | 9 | Unpinned boto3, cfnresponse limitations, broad exception handling, duplicated logic, variable scope issues, monolithic design, no retry logic, STS credential risk, security posture gaps |
| **Low** | 4 | Hardcoded fallback regions, no input validation, no DLQ, no monitoring |

## Summary by Category

### 1. EOL/Deprecated Runtimes and Frameworks — **High**

| Finding | Severity | Source Location |
|---|---|---|
| Python 3.9 runtime (EOL October 2025) | **High** | `enable-guardduty.yaml` → `Runtime: python3.9` |
| Deprecated `DataSources` API parameter | **High** | `lambda/index.py` → `enable_guardduty_member()` |

### 2. Outdated Dependencies — **Medium**

| Finding | Severity | Source Location |
|---|---|---|
| boto3 not version-pinned | **Medium** | `lambda/index.py` → line 1 |
| cfnresponse module limitations | **Medium** | `lambda/index.py` → line 4 |

### 3. Code Quality Issues — **Medium/Low**

| Finding | Severity | Source Location |
|---|---|---|
| Broad exception handling (5 instances) | **Medium** | Multiple locations in `lambda/index.py` |
| Duplicated enable logic in lambda_handler | **Medium** | `lambda/index.py` → `lambda_handler()` |
| Variable scope issue with `account` | **Medium** | `lambda/index.py` → `enable_guardduty_member()` |
| Monolithic Lambda function | **Medium** | `lambda/index.py` (entire file) |
| No retry/backoff logic | **Medium** | Throughout `lambda/index.py` |
| STS credential expiration risk | **Medium** | `lambda/index.py` → `assume_role()` |
| Hardcoded fallback regions | **Low** | `lambda/index.py` → `get_control_tower_regions()` |
| No environment variable validation | **Low** | `lambda/index.py` → module level |

### 4. Security Concerns — **Medium/Low**

| Finding | Severity | Source Location |
|---|---|---|
| KMS key policy with `kms:*` for root | **Medium** | `lambda/index.py` → `create_kms_key()` |
| No S3 public access block | **Medium** | `lambda/index.py` → `create_s3_destination()` |
| MFADelete set to 'Disabled' | **Medium** | `lambda/index.py` → `create_s3_destination()` |
| Wildcard resources in IAM policy | **Medium** | `enable-guardduty.yaml` → IAM Policy |
| No input sanitization | **Low** | `lambda/index.py` → module level |

### 5. Architectural/Operational Concerns — **Low**

| Finding | Severity | Source Location |
|---|---|---|
| No Dead Letter Queue | **Low** | `enable-guardduty.yaml` → Lambda |
| No CloudWatch Alarms | **Low** | `enable-guardduty.yaml` |
| 600s timeout may be insufficient | **Low** | `enable-guardduty.yaml` → `Timeout: 600` |

## Recommended Next Steps

1. **Immediate**: Run `AWS/python-version-upgrade` transformation to upgrade Python 3.9 → 3.12
2. **High Priority**: Migrate deprecated `DataSources` parameter to `Features` parameter in GuardDuty API calls
3. **Medium Priority**: Address code quality issues (duplicate logic, exception handling, retry logic)
4. **Lower Priority**: Enhance security posture (S3 public access block, KMS policy tightening) and add operational monitoring
