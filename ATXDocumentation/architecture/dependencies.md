# Dependencies — CfCT-Amazon-GuardDuty

> **Sources:** [`lambda/index.py`](../../lambda/index.py) | [`enable-guardduty.yaml`](../../enable-guardduty.yaml)

---

## 1. Internal Function Dependencies

### Function Call Graph

```
lambda_handler (Line 43)
│
├─► get_control_tower_regions() (Line 86)
│   └─► CloudFormation: list_stack_instances [paginated]
│
├─► assume_role(guardduty_master_account_id, role_to_assume) (Line 103)
│   └─► get_partition() (Line 19)
│       └─► STS: get_caller_identity
│
├─► get_all_accounts() (Line 121)
│   └─► Organizations: list_accounts [paginated]
│
├─► _enable_guardduty_workflow() (Line 25)  ◄── [Create/Update/EventBridge path]
│   ├─► create_s3_destination() (Line 134)
│   │   ├─► get_partition() (Line 19)
│   │   ├─► assume_role(log_archive_account_id, role_to_assume) (Line 103)
│   │   └─► create_kms_key() (Line 262)
│   │       └─► get_partition() (Line 19)
│   ├─► enable_guardduty_master(region) (Line 327)
│   └─► enable_guardduty_member(...) (Line 376)
│       └─► chunks(lst, 50) (Line 458)
│
├─► disable_guardduty_member() (Line 477)  ◄── [Delete path]
│   └─► assume_role(account_id, role_to_assume) (Line 103)
│
└─► disable_guardduty_master() (Line 463)  ◄── [Delete path]
```

### Global Variable Dependencies

| Variable | Defined At | Type | Used By |
|---|---|---|---|
| `guardduty_master_account_id` | Line 14 | `str` (env var) | `lambda_handler`, `enable_guardduty_master`, `enable_guardduty_member`, `create_s3_destination`, `create_kms_key`, `disable_guardduty_master` |
| `log_archive_account_id` | Line 15 | `str` (env var) | `create_s3_destination` |
| `role_to_assume` | Line 16 | `str` (env var) | `lambda_handler`, `create_s3_destination`, `disable_guardduty_member` |
| `logger` | Line 10 | `logging.Logger` | All functions |

---

## 2. External Library Dependencies

### Direct Dependencies

| Library | Import Location | Version | Pinned? | Purpose |
|---|---|---|---|---|
| `boto3` | Line 1 | Not specified | ❌ No | AWS SDK — all AWS API interactions |
| `cfnresponse` | Line 7 | Not specified | ❌ No | CloudFormation Custom Resource response helper |

### Transitive Dependencies

| Library | Via | Purpose |
|---|---|---|
| `botocore` | `boto3` | Low-level AWS SDK; `ClientError` exception used throughout (Line 8) |
| `jmespath` | `boto3` | JSON query language used internally by boto3 |
| `s3transfer` | `boto3` | S3 transfer utilities |
| `urllib3` | `botocore` | HTTP client |
| `python-dateutil` | `botocore` | Date parsing |

### Standard Library Dependencies

| Module | Import Location | Purpose |
|---|---|---|
| `json` | Line 2 | Serialization of bucket/key policies |
| `logging` | Line 3 | Structured logging throughout |
| `os` | Line 4 | Environment variable access for configuration |
| `typing` | Line 5 | Type annotations (`Any`) |

### ⚠️ Dependency Risk: No `requirements.txt` or Dependency Management

There is **no `requirements.txt`**, `Pipfile`, `pyproject.toml`, or any dependency management file in this project. The Lambda function relies on:
- `boto3` and `botocore` being pre-installed in the Lambda Python 3.12 runtime
- `cfnresponse` being bundled in the `guardduty.zip` deployment package

This creates risks around reproducibility and version drift. See [Technical Debt Report](../technical-debt-report.md).

---

## 3. AWS Service Dependencies

### Services Used at Runtime

| AWS Service | Client Created By | Operations Used | Invocation Context |
|---|---|---|---|
| **Amazon GuardDuty** | `boto3.client('guardduty')` + delegated admin session | `create_detector`, `list_detectors`, `enable_organization_admin_account`, `disable_organization_admin_account`, `list_organization_admin_accounts`, `create_publishing_destination`, `list_publishing_destinations`, `update_publishing_destination`, `update_detector`, `update_organization_configuration`, `create_members`, `update_member_detectors`, `delete_detector` | Management Account + Delegated Admin |
| **Amazon S3** | Log Archive session | `create_bucket`, `put_bucket_policy`, `put_bucket_encryption`, `put_bucket_versioning`, `put_bucket_logging` | Log Archive Account |
| **AWS KMS** | GuardDuty Master session | `describe_key`, `create_key`, `create_alias`, `enable_key_rotation` | GuardDuty Master Account |
| **AWS STS** | `boto3.client('sts')` | `get_caller_identity`, `assume_role` | Management Account |
| **AWS Organizations** | `boto3.client('organizations')` | `list_accounts` (paginated) | Management Account |
| **AWS CloudFormation** | `boto3.client('cloudformation')` | `list_stack_instances` (paginated) | Management Account |

### Services Used at Deployment (CloudFormation)

| AWS Service | Resource Type | Purpose |
|---|---|---|
| **AWS Lambda** | `AWS::Lambda::Function` | Hosts the orchestration function |
| **AWS IAM** | `AWS::IAM::Role` | Service execution role |
| **Amazon EventBridge** | `AWS::Events::Rule` | Lifecycle trigger for new accounts |
| **Amazon CloudWatch Logs** | `AWS::Logs::LogGroup` | Lambda function logging |

---

## 4. Non-Code Service Definitions (CloudFormation)

### Resource-to-Code Mapping

| CloudFormation Resource | Type | Code Component | Relationship |
|---|---|---|---|
| `CustomResourceEnableGuardDuty` | `Custom::EnableGuardDuty` | `lambda_handler()` (Line 43) | Triggers Lambda with `RequestType` (Create/Update/Delete) |
| `LambdaEnableGuardDuty` | `AWS::Lambda::Function` | `lambda/index.py` | Deploys the code with `Handler: index.lambda_handler` |
| `LambdaRoleEnableGuardDuty` | `AWS::IAM::Role` | All AWS API calls in `index.py` | Provides IAM permissions for all boto3 operations |
| `LifeCycleRuleGuardDuty` | `AWS::Events::Rule` | `lambda_handler()` (Line 43) | Triggers Lambda via EventBridge (no `RequestType`) |
| `PermissionForCTEventToInvokeLambda` | `AWS::Lambda::Permission` | — | Allows EventBridge to invoke the Lambda |
| `LambdaLogGroup` | `AWS::Logs::LogGroup` | `logger` (Line 10) | Captures all `logging.info/warning/exception` output |

### Environment Variable Bridge

CloudFormation template parameters are passed to the Lambda function as environment variables, bridging infrastructure configuration to runtime code:

| Template Parameter | Environment Variable | Python Variable | Used By |
|---|---|---|---|
| `GuardDutyMasterAccountId` | `GUARDDUTY_MASTER_ACCOUNT_ID` | `guardduty_master_account_id` (Line 14) | Multiple functions |
| `LogArchiveAccountId` | `LOG_ARCHIVE_ACCOUNT_ID` | `log_archive_account_id` (Line 15) | `create_s3_destination` |
| `RoleToAssume` | `ROLE_TO_ASSUME` | `role_to_assume` (Line 16) | `assume_role` callers |

---

## 5. Cross-Account Dependency Map

```
┌──────────────────────────────────┐
│   Management Account             │
│   ┌────────────────────────────┐ │
│   │ Lambda Function            │ │
│   │ (index.lambda_handler)     │ │
│   └────────┬───────────────────┘ │
│            │ STS AssumeRole      │
└────────────┼─────────────────────┘
             │
    ┌────────┴────────┐
    ▼                 ▼
┌───────────────┐ ┌───────────────┐
│ GuardDuty     │ │ Log Archive   │
│ Master Acct   │ │ Account       │
│ ┌───────────┐ │ │ ┌───────────┐ │
│ │ GuardDuty │ │ │ │ S3 Bucket │ │
│ │ KMS Key   │ │ │ │ KMS Key   │ │
│ └───────────┘ │ │ └───────────┘ │
└───────────────┘ └───────────────┘
                         ▲
                         │
             ┌───────────┘
             │ GuardDuty Findings
    ┌────────┴────────┐
    │  Member Accounts │
    │  (all ACTIVE)    │
    └─────────────────┘
```

---

## Related Documentation

- [Dependency Analysis (Detailed)](../analysis/dependency-analysis.md)
- [API Reference](../reference/api-reference.md)
- [System Overview](system-overview.md)
- [Components](components.md)
- [Security Patterns](../analysis/security-patterns.md)
