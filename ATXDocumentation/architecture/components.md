# Components

> **Related**: [System Overview](./system-overview.md) | [Dependencies](./dependencies.md) | [Patterns](./patterns.md) | [Program Structure](../reference/program-structure.md)

## Overview

The solution consists of two primary artifacts: a Python Lambda function (`lambda/index.py`) and a CloudFormation template (`enable-guardduty.yaml`), supported by a parameter file. Together, these create 5 CloudFormation resources and implement 11 Python functions.

---

## 1. Lambda Function — `Lambda-Enable-GuardDuty`

**Source**: `lambda/index.py` (399 lines)

The Lambda function is the core orchestration engine. It handles three invocation paths: CloudFormation Create/Update, CloudFormation Delete, and EventBridge lifecycle events.

### Functions

| # | Function | Lines | Parameters | Returns | Purpose |
|---|---|---|---|---|---|
| 1 | `lambda_handler` | 12-90 | `event`, `context` | None | Main entry point; routes events to enable/disable paths |
| 2 | `get_control_tower_regions` | 92-108 | None | `list[str]` | Discovers CT governed regions via StackSet introspection |
| 3 | `assume_role` | 110-132 | `aws_account_id`, `role_to_assume` | `boto3.Session` | Creates STS session for cross-account access |
| 4 | `get_all_accounts` | 134-155 | None | `list[dict]` | Paginated listing of ACTIVE org accounts |
| 5 | `create_s3_destination` | 157-254 | `sts_session` | `dict` | Creates S3 bucket with KMS encryption for findings |
| 6 | `create_kms_key` | 256-315 | `session`, `region` | `str` (ARN) | Idempotent KMS key creation with alias check |
| 7 | `enable_guardduty_master` | 317-353 | `region` | `bool` | Creates detector and delegates admin |
| 8 | `enable_guardduty_member` | 355-399 | `session`, `region`, `dest_props`, `accounts` | None | Configures members with S3/EKS protection |
| 9 | `disable_guardduty_master` | ~401-413 | None | None | Removes delegated admin |
| 10 | `disable_guardduty_member` | ~415-440 | `session`, `region`, `accounts` | None | Deletes detectors in all member accounts |
| 11 | `chunks` | ~442-444 | `l`, `n` | Generator | Batch utility for list chunking |

### Module-Level Configuration
- `guardduty_master_account_id` — from `GUARDDUTY_MASTER_ACCOUNT_ID` env var
- `log_archive_account_id` — from `LOG_ARCHIVE_ACCOUNT_ID` env var
- `role_to_assume` — from `ROLE_TO_ASSUME` env var

---

## 2. CloudFormation Template Resources

**Source**: `enable-guardduty.yaml` (157 lines)

### 2.1 `CustomResourceEnableGuardDuty` — `Custom::EnableGuardDuty`
- **Purpose**: Triggers the Lambda function immediately upon stack creation
- **Dependencies**: `LambdaEnableGuardDuty` (ServiceToken)
- **Behavior**: Sends Create/Update/Delete events to Lambda based on stack lifecycle

### 2.2 `LambdaEnableGuardDuty` — `AWS::Lambda::Function`
- **Purpose**: The Lambda function resource definition
- **Configuration**:
  - Runtime: `python3.9`
  - Architecture: `x86_64`
  - Memory: 256 MB
  - Timeout: 600 seconds
  - Handler: `index.lambda_handler`
- **Environment Variables**: `GUARDDUTY_MASTER_ACCOUNT_ID`, `LOG_ARCHIVE_ACCOUNT_ID`, `ROLE_TO_ASSUME`
- **Dependencies**: `LambdaRoleEnableGuardDuty` (execution role)

### 2.3 `LambdaRoleEnableGuardDuty` — `AWS::IAM::Role`
- **Purpose**: Execution role granting Lambda the permissions needed for all operations
- **Managed Policies**: `AWSLambdaBasicExecutionRole`
- **Inline Policy** (`Enable-GuardDuty`):
  - STS AssumeRole (with Organization ID condition)
  - GuardDuty operations (12 actions on `*` resource)
  - S3 operations (scoped to `aws-guardduty-{LogArchiveAccountId}-{Region}`)
  - KMS operations (CreateAlias, CreateKey, DescribeKey, EnableKeyRotation on `*`)
  - Organizations operations (mixed scoped and wildcard resources)
  - CloudFormation ListStackInstances

### 2.4 `LifeCycleRuleGuardDuty` — `AWS::Events::Rule`
- **Purpose**: EventBridge rule triggered on Control Tower `CreateManagedAccount` events
- **Event Pattern**: Matches `aws.controltower` source with `CreateManagedAccount` event
- **Target**: `LambdaEnableGuardDuty` Lambda function

### 2.5 `PermissionForCTEventToInvokeLambda` — `AWS::Lambda::Permission`
- **Purpose**: Grants EventBridge permission to invoke the Lambda function
- **Principal**: `events.amazonaws.com`
- **Source**: `LifeCycleRuleGuardDuty` ARN

---

## 3. CloudFormation Parameters

**Source**: `enable-guardduty.yaml` (Parameters section) and `enable-guardduty.json`

| Parameter | Type | Validation | Default | Purpose |
|---|---|---|---|---|
| `OrganizationId` | String | Pattern: `^[o][\-][a-z0-9]{10}$`, 12 chars | — | AWS Organizations ID for IAM condition |
| `GuardDutyMasterAccountId` | String | Pattern: `^[0-9]{12}$` | — | Account to be GuardDuty delegated admin |
| `LogArchiveAccountId` | String | Pattern: `^[0-9]{12}$` | — | Account for S3 findings bucket |
| `S3SourceBucket` | String | — | — | S3 bucket containing Lambda code zip |
| `S3Key` | String | — | — | S3 key path to Lambda code zip |
| `RoleToAssume` | String | — | `AWSControlTowerExecution` | Cross-account role name |

---

## Component Interaction Map

```
CloudFormation Stack
    │
    ├── Custom Resource ──────▶ Lambda Function
    │                              │
    │                              ├── STS AssumeRole ──▶ GuardDuty Master Account
    │                              │                         ├── KMS Key Management
    │                              │                         └── GuardDuty Detector Config
    │                              │
    │                              ├── STS AssumeRole ──▶ Log Archive Account
    │                              │                         └── S3 Bucket Management
    │                              │
    │                              ├── Organizations ──▶ Account Enumeration
    │                              │
    │                              └── CloudFormation ──▶ StackSet Region Discovery
    │
    ├── EventBridge Rule ─────▶ Lambda Function (New Account trigger)
    │
    ├── Lambda Permission ────▶ EventBridge → Lambda invocation grant
    │
    └── IAM Role ─────────────▶ Lambda execution permissions
```
