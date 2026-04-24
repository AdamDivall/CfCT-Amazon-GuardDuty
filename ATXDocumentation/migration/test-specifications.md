# Test Specifications

> **Related**: [Component Order](./component-order.md) | [Validation Criteria](./validation-criteria.md) | [Workflows](../behavior/workflows.md) | [Business Logic](../behavior/business-logic.md)

## Overview

This document specifies test cases for validating the CfCT Amazon GuardDuty integration after any migration or code changes. Tests are organized by component and workflow.

---

## Test Suite 1: Lambda Function Deployment

### TC-1.1: Lambda Function Creation
- **Precondition**: CloudFormation stack deployed via CfCT
- **Verify**: Lambda function `Lambda-Enable-GuardDuty` exists
- **Verify**: Runtime is the target version (e.g., `python3.12`)
- **Verify**: Memory is 256 MB, timeout is 600 seconds
- **Verify**: Environment variables are set correctly
- **Verify**: Execution role is attached

### TC-1.2: Lambda Function Invocation
- **Precondition**: Lambda function deployed
- **Verify**: Lambda can be invoked without import errors
- **Verify**: All Python modules load successfully (boto3, json, os, cfnresponse, botocore)

### TC-1.3: IAM Role Permissions
- **Precondition**: IAM role deployed
- **Verify**: Lambda can call STS AssumeRole for organization accounts
- **Verify**: Lambda can call GuardDuty APIs
- **Verify**: Lambda can call Organizations APIs
- **Verify**: Lambda can call CloudFormation list_stack_instances

---

## Test Suite 2: GuardDuty Enable Flow

### TC-2.1: Region Discovery
- **Precondition**: Control Tower deployed with governed regions
- **Verify**: `get_control_tower_regions()` returns correct list of CT governed regions
- **Verify**: Regions match the StackSet `AWSControlTowerBP-BASELINE-CLOUDWATCH` instances
- **Verify**: Fallback to hardcoded regions does NOT occur (unless StackSet is unavailable)

### TC-2.2: S3 Bucket Creation
- **Precondition**: Log Archive Account accessible
- **Verify**: S3 bucket `guardduty-{account_id}-{region}` is created
- **Verify**: Bucket policy contains all 5 required statements
- **Verify**: Default encryption is SSE-KMS with the correct KMS key
- **Verify**: Versioning is enabled
- **Verify**: Access logging targets the correct Control Tower logs bucket
- **Verify**: Idempotent — re-running does not fail for existing bucket

### TC-2.3: KMS Key Creation
- **Precondition**: GuardDuty Master Account accessible
- **Verify**: KMS key exists with alias `alias/ControlTowerGuardduty`
- **Verify**: Key policy has 4 statements (root, admin, use, grant)
- **Verify**: Key rotation is enabled
- **Verify**: Idempotent — re-running returns existing key ARN

### TC-2.4: GuardDuty Detector — Management Account
- **Precondition**: Management Account access
- **Verify**: GuardDuty detector exists in each CT governed region
- **Verify**: Detector is enabled
- **Verify**: Idempotent — existing detectors are not duplicated

### TC-2.5: Delegated Admin Configuration
- **Precondition**: Detector exists in Management Account
- **Verify**: GuardDuty Master Account is configured as delegated admin
- **Verify**: `list_organization_admin_accounts()` returns the correct account ID
- **Verify**: Idempotent — re-running does not fail

### TC-2.6: Publishing Destination
- **Precondition**: Delegated admin configured
- **Verify**: Publishing destination exists for each CT governed region
- **Verify**: Destination type is S3
- **Verify**: Destination ARN matches the S3 bucket
- **Verify**: KMS key ARN matches the CMK

### TC-2.7: Organization Configuration
- **Precondition**: Delegated admin configured
- **Verify**: Auto-enable is set to True for new members
- **Verify**: S3 protection is configured (via `Features` or `DataSources`)
- **Verify**: EKS Audit Log protection is configured

### TC-2.8: Member Account Enrollment
- **Precondition**: Organization configuration set
- **Verify**: All ACTIVE organization accounts are GuardDuty members
- **Verify**: GuardDuty Master Account is NOT added as its own member
- **Verify**: S3 protection is enabled for all members
- **Verify**: Unprocessed accounts list is empty

---

## Test Suite 3: GuardDuty Disable Flow

### TC-3.1: Member Detector Deletion
- **Precondition**: GuardDuty enabled across all accounts/regions
- **Verify**: GuardDuty detector is deleted in each member account in each region
- **Verify**: Deletion is confirmed via CloudWatch Logs

### TC-3.2: Delegated Admin Removal
- **Precondition**: Member detectors deleted
- **Verify**: Delegated admin is disabled for the GuardDuty Master Account
- **Verify**: `list_organization_admin_accounts()` returns empty

### TC-3.3: Resource Retention
- **Precondition**: Disable flow complete
- **Verify**: S3 bucket is NOT deleted (compliance retention)
- **Verify**: KMS key is NOT deleted
- **Verify**: S3 bucket contents are preserved

---

## Test Suite 4: EventBridge New Account Flow

### TC-4.1: EventBridge Rule Configuration
- **Verify**: EventBridge rule exists with correct event pattern
- **Verify**: Rule targets the Lambda function
- **Verify**: Lambda permission allows EventBridge invocation

### TC-4.2: New Account Onboarding
- **Precondition**: GuardDuty enabled; new account created via Control Tower
- **Verify**: Lambda is invoked by EventBridge event
- **Verify**: New account is added as GuardDuty member in all CT regions
- **Verify**: S3 protection is enabled for the new account
- **Verify**: Existing accounts are not disrupted (idempotent)

---

## Test Suite 5: Error Handling

### TC-5.1: CloudFormation Error Response
- **Verify**: On error, `cfnresponse.FAILED` is sent to CloudFormation
- **Verify**: Error message is included in the response

### TC-5.2: Region Skip Behavior
- **Verify**: If `enable_guardduty_master()` fails for a region, that region is skipped
- **Verify**: Other regions continue to be processed

### TC-5.3: Idempotency
- **Verify**: Running the enable flow multiple times does not create duplicate resources
- **Verify**: Running the enable flow after partial failure completes remaining operations
