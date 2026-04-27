# Components — CfCT-Amazon-GuardDuty

> **Sources:** [`lambda/index.py`](../../lambda/index.py) | [`enable-guardduty.yaml`](../../enable-guardduty.yaml)

---

## Component Overview

The system consists of 6 CloudFormation-managed components and 3 runtime-created components. All CloudFormation components are deployed in the Management Account's Control Tower home region.

---

## 1. Lambda Function — `Lambda-Enable-GuardDuty`

**Defined in:** `enable-guardduty.yaml` → `LambdaEnableGuardDuty`
**Implemented in:** `lambda/index.py` (605 lines, 13 functions)

| Property | Value |
|---|---|
| Runtime | Python 3.12 |
| Handler | `index.lambda_handler` |
| Memory | 256 MB |
| Timeout | 600 seconds (10 minutes) |
| Architecture | x86_64 |
| Code Source | S3 bucket (parameterized) |

**Responsibility:** Core orchestration engine. Handles all business logic for enabling, configuring, and disabling GuardDuty across the organization.

**Interfaces:**
- **Input:** CloudFormation Custom Resource events or EventBridge events
- **Output:** cfnresponse signals (CloudFormation path) or CloudWatch Logs

---

## 2. CloudFormation Custom Resource — `CustomResourceEnableGuardDuty`

**Defined in:** `enable-guardduty.yaml` → `CustomResourceEnableGuardDuty`
**Type:** `Custom::EnableGuardDuty`

**Responsibility:** Triggers the Lambda function during CloudFormation stack lifecycle events (Create, Update, Delete).

**Interfaces:**
- **Input:** CloudFormation stack operations
- **Output:** Lambda invocation with `RequestType` in event payload

---

## 3. EventBridge Rule — `LifeCycleRuleGuardDuty`

**Defined in:** `enable-guardduty.yaml` → `LifeCycleRuleGuardDuty`

**Responsibility:** Automatically triggers GuardDuty enablement for newly created AWS accounts enrolled via Control Tower.

**Event Pattern:**
- Source: `aws.controltower`
- Detail type: `AWS Service Event via CloudTrail`
- Event name: `CreateManagedAccount`

**Target:** `LambdaEnableGuardDuty` Lambda function

---

## 4. IAM Role — `LambdaRoleEnableGuardDuty`

**Defined in:** `enable-guardduty.yaml` → `LambdaRoleEnableGuardDuty`
**DeletionPolicy:** Retain
**UpdateReplacePolicy:** Retain

**Responsibility:** Provides the Lambda function with permissions to interact with all required AWS services across the organization.

**Trust Policy:** `lambda.amazonaws.com`

**Permissions Summary:**
| Service | Actions | Resource Scope |
|---|---|---|
| STS | `AssumeRole` | `arn:{partition}:iam::*:role/{RoleToAssume}` (with OrgId condition) |
| GuardDuty | 13 actions (create, list, update, delete, enable, disable) | `*` |
| S3 | `CreateBucket`, `ListBucket`, `PutBucketPolicy`, `PutEncryptionConfiguration`, `PutBucketLogging`, `PutBucketVersioning`, `GetObject` | Specific bucket ARN |
| KMS | `CreateAlias`, `CreateKey`, `DescribeKey`, `EnableKeyRotation` | `*` |
| Organizations | 7 actions (describe, enable, list, register) | `*` and specific account/OU ARNs |
| CloudFormation | `ListStackInstances` | `*` |

---

## 5. CloudWatch Log Group — `LambdaLogGroup`

**Defined in:** `enable-guardduty.yaml` → `LambdaLogGroup`
**Log Group Name:** `/aws/lambda/Lambda-Enable-GuardDuty`
**Retention:** 90 days

**Responsibility:** Captures all Lambda function execution logs.

---

## 6. Lambda Permission — `PermissionForCTEventToInvokeLambda`

**Defined in:** `enable-guardduty.yaml` → `PermissionForCTEventToInvokeLambda`

**Responsibility:** Grants EventBridge permission to invoke the Lambda function.

---

## Runtime-Created Components

These components are created by the Lambda function at runtime, NOT by CloudFormation:

### 7. S3 Bucket — GuardDuty Findings Publishing Destination

**Created by:** `create_s3_destination()` (Line 134)
**Location:** Log Archive Account
**Naming:** `guardduty-{account_id}-{region}`

**Configuration:**
- KMS server-side encryption
- Bucket versioning enabled
- Access logging enabled (to `aws-controltower-s3-access-logs-{account_id}-{region}`)
- Bucket policy with 5 security statements

### 8. KMS Key — GuardDuty Findings Encryption

**Created by:** `create_kms_key()` (Line 262)
**Location:** GuardDuty Master Account
**Alias:** `alias/ControlTowerGuardduty`

**Configuration:**
- Key rotation enabled
- 4-statement key policy (admin, operators, service use, grants)

### 9. GuardDuty Detectors — Per-Region, Per-Account

**Created by:** `enable_guardduty_master()` (Line 327) and `enable_guardduty_member()` (Line 376)
**Location:** Management Account + all member accounts, per region

**Features Enabled:**
- S3_DATA_EVENTS, EKS_AUDIT_LOGS, EBS_MALWARE_PROTECTION
- RDS_LOGIN_EVENTS, LAMBDA_NETWORK_LOGS, RUNTIME_MONITORING

---

## Component Interaction Diagram

```
┌─────────────────────────────────────────────────────────────┐
│                   CloudFormation Stack                        │
│                                                              │
│  ┌──────────────┐    triggers    ┌──────────────────────┐    │
│  │  Custom       ├──────────────►│  Lambda Function      │    │
│  │  Resource     │               │  (Lambda-Enable-GD)   │    │
│  └──────────────┘               │                        │    │
│                                  │  uses ┌────────────┐  │    │
│  ┌──────────────┐    triggers    │  ◄────┤ IAM Role   │  │    │
│  │  EventBridge  ├──────────────►│       └────────────┘  │    │
│  │  Rule         │               │                        │    │
│  └──────────────┘               │  logs  ┌────────────┐  │    │
│                                  │  ─────►│ CloudWatch │  │    │
│  ┌──────────────┐    permits     │       │ Log Group  │  │    │
│  │  Lambda       ├───────────────┤       └────────────┘  │    │
│  │  Permission   │               └────────────────────────┘    │
│  └──────────────┘                                             │
└───────────────────────────────────────────────────────────────┘
         │                              │
         │                     STS AssumeRole
         │                              │
         ▼                              ▼
  ┌──────────────┐              ┌──────────────────┐
  │ Control Tower│              │ GuardDuty Master │
  │ (source of   │              │ / Log Archive    │
  │  events)     │              │ Accounts         │
  └──────────────┘              │ ┌──────────────┐ │
                                │ │ S3 Bucket    │ │
                                │ │ KMS Key      │ │
                                │ │ GD Detectors │ │
                                │ └──────────────┘ │
                                └──────────────────┘
```

---

## Related Documentation

- [System Overview](system-overview.md)
- [Dependencies](dependencies.md)
- [Patterns](patterns.md)
- [Component Diagram](../diagrams/structural/component-diagram.md)
- [API Reference](../reference/api-reference.md)
