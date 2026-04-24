# Maintenance Burden Assessment

> **Related**: [Technical Debt Report (Root)](../technical-debt-report.md) | [Summary](./summary.md) | [Outdated Components](./outdated-components.md) | [Remediation Plan](./remediation-plan.md)

## Overview

This document assesses areas of the codebase that create ongoing maintenance burden, increase the risk of regressions, and reduce developer productivity when making changes.

---

## 1. Duplicated Enable Logic — **Medium Severity**

### Location
- `lambda/index.py`, `lambda_handler()` function
- Lines ~30-52 (CloudFormation path) and lines ~71-90 (EventBridge path)

### Description
The GuardDuty enable orchestration logic is duplicated between two code paths:
1. **CloudFormation path**: Triggered by `Create` or `Update` RequestType events
2. **EventBridge path**: Triggered when no `RequestType` is present in the event

Both paths execute nearly identical logic:
- Call `create_s3_destination()`
- Loop through Control Tower regions filtered by GuardDuty availability
- Call `enable_guardduty_master()` with skip region logic
- Call `enable_guardduty_member()`

### Maintenance Impact
- Any bug fix or feature enhancement must be applied in two places
- Risk of logic divergence when one path is updated and the other is forgotten
- Increased testing surface area

### Recommended Resolution
Extract the shared enable logic into a dedicated helper function (e.g., `enable_guardduty_all_regions()`) called by both the CloudFormation and EventBridge handlers.

---

## 2. Broad Exception Handling — **Medium Severity**

### Locations (5 instances)
| Function | Line Context | Exception Type | Behavior |
|---|---|---|---|
| `get_control_tower_regions()` | StackSet lookup | `Exception` | Falls back to hardcoded regions |
| `create_s3_destination()` | S3 bucket creation | `Exception` | Prints "already exists" and continues |
| `create_kms_key()` | KMS describe key | `Exception` | Creates new key |
| `enable_guardduty_master()` | Detector/admin check | `Exception` | Sets skipregion=True |
| `enable_guardduty_master()` | Delegated admin check | `Exception` | Prints error |

### Maintenance Impact
- Debugging production issues is significantly harder — exceptions are caught but not properly categorized
- Silent fallback behaviors mask real errors (e.g., permissions issues hidden behind "already exists" messages)
- No structured logging or error classification

### Recommended Resolution
- Replace `Exception` catches with specific exceptions (`ClientError`, `BotoCoreError`)
- Add structured logging with error codes and context
- Distinguish between expected states (resource already exists) and actual errors

---

## 3. Monolithic Lambda Function — **Medium Severity**

### Location
- `lambda/index.py` — single file, 399 lines, 11 functions handling all concerns

### Description
The Lambda function handles:
- CloudFormation Custom Resource lifecycle management
- EventBridge event processing
- S3 bucket creation and configuration
- KMS key management
- GuardDuty detector management
- GuardDuty member account management
- Cross-account role assumption
- Organization account enumeration

### Maintenance Impact
- No separation of concerns; changes to any area risk affecting others
- Cannot independently test or deploy individual capabilities
- Difficult to add new features without increasing complexity
- Single timeout applies to all operations

### Recommended Resolution
- Split into separate Lambda functions or use a Step Functions orchestration
- Create utility modules for cross-account operations, S3 management, and KMS management
- Use Lambda layers for shared code

---

## 4. No Retry Logic for AWS API Calls — **Medium Severity**

### Location
- Throughout `lambda/index.py` — all boto3 API calls

### Description
No retry logic with exponential backoff is implemented for any AWS API call. The default boto3 retry behavior (3 retries with some exceptions) is the only protection against transient failures.

### Maintenance Impact
- Operations in large organizations with many accounts/regions are prone to API throttling
- Transient network issues cause complete failure
- Debugging throttling-related failures requires investigation of CloudWatch logs

### Recommended Resolution
- Configure boto3 retry configuration with `Config(retries={'max_attempts': 5, 'mode': 'adaptive'})`
- Add explicit retry logic for critical operations
- Implement circuit breaker pattern for cross-account operations

---

## 5. STS Credential Lifetime Management — **Medium Severity**

### Location
- `lambda/index.py`, `assume_role()` function and its callers

### Description
STS credentials are obtained once for the GuardDuty master account at the start of `lambda_handler()` and reused across all region iterations. The default STS assumed role session duration is 1 hour, but the Lambda function timeout is 10 minutes (600 seconds). While the Lambda timeout currently prevents credential expiry, this design doesn't account for:
- Individual `assume_role()` calls in `disable_guardduty_member()` for each account in each region
- Future timeout increases or architectural changes

### Maintenance Impact
- Obscure failures in large organizations where credential refresh may be needed
- Difficult to diagnose "expired token" errors in production

### Recommended Resolution
- Implement credential refresh logic
- Consider refreshing sessions per-region rather than using a single global session
- Add explicit session duration parameter to `assume_role()`

---

## 6. Missing Operational Observability — **Low Severity**

### Location
- `enable-guardduty.yaml` — CloudFormation template

### Description
The CloudFormation template lacks:
- CloudWatch Alarms (Lambda errors, duration, throttles)
- CloudWatch Dashboard
- SNS notifications for failures
- Dead Letter Queue for Lambda
- X-Ray tracing configuration

### Maintenance Impact
- No automated alerting on failures
- Manual log investigation required for issue detection
- Failed EventBridge invocations are lost silently

### Recommended Resolution
- Add CloudWatch Alarms for Lambda error rate and duration
- Configure a Dead Letter Queue (SQS) for the Lambda function
- Enable X-Ray active tracing for distributed tracing visibility
- Add SNS topic for operational notifications

---

## 7. Hardcoded Configuration Values — **Low Severity**

### Location
- `lambda/index.py`, `get_control_tower_regions()` — `{'us-east-1', 'eu-west-2'}`
- `lambda/index.py`, `create_s3_destination()` — `allowed_regions` list
- `lambda/index.py`, `create_kms_key()` — `'alias/ControlTowerGuardduty'`
- `lambda/index.py`, `create_s3_destination()` — `'aws-controltower-s3-access-logs-...'` bucket naming

### Maintenance Impact
- Configuration changes require code changes and redeployment
- Hardcoded values may not match the actual environment

### Recommended Resolution
- Move configurable values to environment variables or SSM Parameter Store
- Use CloudFormation parameters for customizable values
