# Remediation Plan

> **Related**: [Technical Debt Report (Root)](../technical-debt-report.md) | [Summary](./summary.md) | [Outdated Components](./outdated-components.md) | [Maintenance Burden](./maintenance-burden.md)

## Overview

This document provides a prioritized remediation plan for all identified technical debt items. Items are ordered by severity and impact, with specific upgrade paths and implementation guidance.

---

## Phase 1: Critical — EOL/Deprecated Runtimes (High Severity)

### 1.1 Upgrade Python Runtime from 3.9 to 3.12+

| Attribute | Detail |
|---|---|
| **Severity** | High |
| **Effort** | Low |
| **Risk** | Low |
| **Source** | `enable-guardduty.yaml` → `Runtime: python3.9` |

**Steps:**
1. Run `AWS/python-version-upgrade` transformation to upgrade to Python 3.12
2. Update `enable-guardduty.yaml` to set `Runtime: python3.12`
3. Test Lambda function with updated runtime in a non-production environment
4. Validate all boto3 API calls function correctly
5. Deploy updated CloudFormation stack

**Validation:**
- Lambda function deploys and invokes successfully
- All GuardDuty operations complete in test organization
- CloudWatch Logs show no runtime-related errors

### 1.2 Migrate Deprecated GuardDuty API Parameters

| Attribute | Detail |
|---|---|
| **Severity** | High |
| **Effort** | Low |
| **Risk** | Low |
| **Source** | `lambda/index.py` → `enable_guardduty_member()` |

**Steps:**
1. Replace `DataSources` parameter in `update_detector()`:
   ```python
   # Before (deprecated):
   DataSources={'S3Logs': {'Enable': True}, 'Kubernetes': {'AuditLogs': {'Enable': True}}}
   
   # After:
   Features=[
       {'Name': 'S3_DATA_EVENTS', 'Status': 'ENABLED'},
       {'Name': 'EKS_AUDIT_LOGS', 'Status': 'ENABLED'}
   ]
   ```
2. Replace `DataSources` in `update_organization_configuration()`:
   ```python
   # Before (deprecated):
   DataSources={'S3Logs': {'AutoEnable': True}, 'Kubernetes': {'AuditLogs': {'AutoEnable': True}}}
   
   # After:
   AutoEnableOrganizationMembers='ALL',
   Features=[
       {'Name': 'S3_DATA_EVENTS', 'AutoEnable': 'ALL'},
       {'Name': 'EKS_AUDIT_LOGS', 'AutoEnable': 'ALL'}
   ]
   ```
3. Replace `DataSources` in `update_member_detectors()`:
   ```python
   # Before (deprecated):
   DataSources={'S3Logs': {'Enable': True}}
   
   # After:
   Features=[{'Name': 'S3_DATA_EVENTS', 'Status': 'ENABLED'}]
   ```
4. Consider enabling additional GuardDuty features: `EKS_RUNTIME_MONITORING`, `RUNTIME_MONITORING`, `RDS_LOGIN_EVENTS`, `LAMBDA_NETWORK_LOGS`, `EBS_MALWARE_PROTECTION`

**Validation:**
- GuardDuty detector shows all configured features enabled
- Organization configuration reflects auto-enable settings
- Member detectors show enabled features

---

## Phase 2: Important — Code Quality and Dependencies (Medium Severity)

### 2.1 Pin boto3 Dependency

| Attribute | Detail |
|---|---|
| **Severity** | Medium |
| **Effort** | Low |
| **Risk** | Low |

**Steps:**
1. Create `lambda/requirements.txt` with pinned boto3 version
2. Update deployment process to package dependencies with Lambda zip
3. Consider using a Lambda Layer for boto3

### 2.2 Refactor Duplicated Enable Logic

| Attribute | Detail |
|---|---|
| **Severity** | Medium |
| **Effort** | Moderate |
| **Risk** | Low |

**Steps:**
1. Extract shared enable logic from `lambda_handler()` into a helper function:
   ```python
   def _enable_guardduty_all_regions(guardduty_master_account_session, control_tower_regions, guardduty_regions, accounts):
       publishing_destination = create_s3_destination(guardduty_master_account_session)
       for region in control_tower_regions:
           if region in guardduty_regions:
               skipregion = enable_guardduty_master(region)
               if not skipregion:
                   enable_guardduty_member(guardduty_master_account_session, region, publishing_destination, accounts)
   ```
2. Call the helper function from both CloudFormation and EventBridge handlers
3. Test both invocation paths

### 2.3 Improve Exception Handling

| Attribute | Detail |
|---|---|
| **Severity** | Medium |
| **Effort** | Moderate |
| **Risk** | Low |

**Steps:**
1. Replace all `except Exception` with specific exception types:
   - `ClientError` for AWS API errors
   - `BotoCoreError` for SDK-level errors
   - `ParamValidationError` for parameter issues
2. Add structured logging with error classification
3. Implement proper error propagation to CloudFormation
4. Remove silent fallbacks where they mask real issues

### 2.4 Add Retry Logic

| Attribute | Detail |
|---|---|
| **Severity** | Medium |
| **Effort** | Moderate |
| **Risk** | Low |

**Steps:**
1. Configure boto3 retry behavior globally:
   ```python
   from botocore.config import Config
   config = Config(retries={'max_attempts': 5, 'mode': 'adaptive'})
   ```
2. Apply config to all boto3 client creation calls
3. Add explicit retry logic for batch operations (create_members, update_member_detectors)

### 2.5 Fix Variable Scope Issue

| Attribute | Detail |
|---|---|
| **Severity** | Medium |
| **Effort** | Low |
| **Risk** | Low |

**Steps:**
1. In `enable_guardduty_member()`, use batch variable (`b` or `i`) in error messages instead of `account`
2. Add proper error context including region and account list being processed

---

## Phase 3: Enhancement — Security and Operations (Medium/Low Severity)

### 3.1 Add S3 Public Access Block

| Attribute | Detail |
|---|---|
| **Severity** | Medium |
| **Effort** | Low |
| **Risk** | Low |

**Steps:**
1. Add `put_public_access_block()` call in `create_s3_destination()`:
   ```python
   s3_client.put_public_access_block(
       Bucket=bucket_name,
       PublicAccessBlockConfiguration={
           'BlockPublicAcls': True,
           'IgnorePublicAcls': True,
           'BlockPublicPolicy': True,
           'RestrictPublicBuckets': True
       }
   )
   ```

### 3.2 Tighten KMS Key Policy

| Attribute | Detail |
|---|---|
| **Severity** | Medium |
| **Effort** | Low |
| **Risk** | Medium (ensure key remains manageable) |

**Steps:**
1. Replace `kms:*` with specific actions for the root principal
2. Add condition keys to limit scope
3. Test that key administration still works after policy change

### 3.3 Add Operational Monitoring

| Attribute | Detail |
|---|---|
| **Severity** | Low |
| **Effort** | Moderate |
| **Risk** | Low |

**Steps:**
1. Add CloudWatch Alarms to `enable-guardduty.yaml`:
   - Lambda Errors > 0
   - Lambda Duration > 500 seconds (approaching timeout)
   - Lambda Throttles > 0
2. Add Dead Letter Queue (SQS) to Lambda configuration
3. Add SNS topic for alarm notifications
4. Enable X-Ray active tracing

### 3.4 Add Input Validation

| Attribute | Detail |
|---|---|
| **Severity** | Low |
| **Effort** | Low |
| **Risk** | Low |

**Steps:**
1. Validate environment variables at Lambda initialization:
   ```python
   def validate_env_vars():
       required = ['GUARDDUTY_MASTER_ACCOUNT_ID', 'LOG_ARCHIVE_ACCOUNT_ID', 'ROLE_TO_ASSUME']
       for var in required:
           if not os.environ.get(var):
               raise ValueError(f"Required environment variable {var} is not set")
   ```
2. Validate account ID format (12-digit numeric)
3. Validate role name format

---

## Remediation Priority Matrix

| Phase | Item | Severity | Effort | Risk |
|---|---|---|---|---|
| 1 | Python 3.9 → 3.12 upgrade | **High** | Low | Low |
| 1 | Deprecated API migration | **High** | Low | Low |
| 2 | Pin boto3 dependency | **Medium** | Low | Low |
| 2 | Refactor duplicate logic | **Medium** | Moderate | Low |
| 2 | Improve exception handling | **Medium** | Moderate | Low |
| 2 | Add retry logic | **Medium** | Moderate | Low |
| 2 | Fix variable scope | **Medium** | Low | Low |
| 3 | S3 public access block | **Medium** | Low | Low |
| 3 | Tighten KMS policy | **Medium** | Low | Medium |
| 3 | Add monitoring | **Low** | Moderate | Low |
| 3 | Add input validation | **Low** | Low | Low |
