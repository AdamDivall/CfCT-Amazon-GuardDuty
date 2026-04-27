# Program Structure — CfCT-Amazon-GuardDuty

> **Source:** [`lambda/index.py`](../../lambda/index.py) (605 lines) | [`enable-guardduty.yaml`](../../enable-guardduty.yaml) (174 lines) | [`enable-guardduty.json`](../../enable-guardduty.json) (25 lines)

---

## File Hierarchy

```
CfCT-Amazon-GuardDuty/
├── lambda/
│   └── index.py                  # Main Lambda function (605 lines)
├── enable-guardduty.yaml         # CloudFormation template (174 lines)
├── enable-guardduty.json         # CloudFormation parameters (25 lines)
├── readme.md                     # Project documentation (96 lines)
├── diagrams/
│   ├── aws-guardduty.png         # Architecture diagram (image)
│   └── aws-guardduty.vsdx        # Architecture diagram (Visio source)
├── guardduty.zip                 # Lambda deployment package
├── build.log                     # Build output log
└── .gitignore                    # Git ignore rules
```

---

## Python Module: `lambda/index.py`

### Module-Level Imports (Lines 1–8)

```python
import boto3                          # AWS SDK for Python
import json                           # JSON serialization
import logging                        # Structured logging
import os                             # Environment variable access
from typing import Any                # Type annotations
import cfnresponse                    # CloudFormation Custom Resource helper
from botocore.exceptions import ClientError  # AWS API error handling
```

### Module-Level Constants (Lines 10–16)

| Variable | Type | Source | Description |
|---|---|---|---|
| `logger` | `logging.Logger` | `logging.getLogger(__name__)` | Module logger set to INFO level |
| `guardduty_master_account_id` | `str` | `os.environ['GUARDDUTY_MASTER_ACCOUNT_ID']` | AWS Account ID for GuardDuty delegated admin |
| `log_archive_account_id` | `str` | `os.environ['LOG_ARCHIVE_ACCOUNT_ID']` | AWS Account ID for Log Archive (S3 bucket) |
| `role_to_assume` | `str` | `os.environ['ROLE_TO_ASSUME']` | IAM Role name for cross-account access |

### Function Inventory

| # | Function | Lines | Parameters | Return Type | Description |
|---|---|---|---|---|---|
| 1 | `get_partition()` | 19–22 | None | `str` | Resolves current AWS partition from STS caller identity |
| 2 | `_enable_guardduty_workflow()` | 25–40 | `guardduty_master_account_session: boto3.Session`, `guardduty_regions: list[str]`, `control_tower_regions: list[str]`, `accounts: list[dict[str, Any]]` | `None` | Shared enablement workflow for CloudFormation and EventBridge paths |
| 3 | `lambda_handler()` | 43–83 | `event: dict[str, Any]`, `context: Any` | `None` | Main Lambda entry point — routes CloudFormation and EventBridge events |
| 4 | `get_control_tower_regions()` | 86–100 | None | `list[str]` | Discovers Control Tower governed regions via CloudFormation StackSet |
| 5 | `assume_role()` | 103–118 | `aws_account_id: str`, `role_to_assume: str` | `boto3.Session` | Assumes IAM role in target account, returns boto3 Session |
| 6 | `get_all_accounts()` | 121–131 | None | `list[dict[str, Any]]` | Lists all ACTIVE accounts in the AWS Organization |
| 7 | `create_s3_destination()` | 134–259 | `sts_session: boto3.Session` | `dict[str, str]` | Creates/configures S3 bucket for GuardDuty findings publishing |
| 8 | `create_kms_key()` | 262–324 | `session: boto3.Session`, `region: str` | `str` | Creates or retrieves KMS key for GuardDuty findings encryption |
| 9 | `enable_guardduty_master()` | 327–373 | `region: str` | `bool` | Enables GuardDuty and delegates admin in Management Account |
| 10 | `enable_guardduty_member()` | 376–455 | `guardduty_master_account_session: boto3.Session`, `region: str`, `destination_properties: dict[str, str]`, `accounts: list[dict[str, Any]]` | `None` | Configures publishing, features, org config, and enrolls members |
| 11 | `chunks()` | 458–460 | `lst: list`, `n: int` | `Generator` | Yields successive n-sized chunks from a list |
| 12 | `disable_guardduty_master()` | 463–474 | None | `None` | Disables GuardDuty delegated admin in Management Account |
| 13 | `disable_guardduty_member()` | 477–501 | `guardduty_master_account_session: boto3.Session`, `region: str`, `accounts: list[dict[str, Any]]` | `None` | Deletes GuardDuty detectors in all member accounts for a region |

### Function Dependency Graph

```
lambda_handler()
├── get_control_tower_regions()
│   └── boto3.client('cloudformation').list_stack_instances()
├── assume_role()
│   └── get_partition()
├── get_all_accounts()
│   └── boto3.client('organizations').list_accounts()
├── _enable_guardduty_workflow()          [Create/Update/EventBridge]
│   ├── create_s3_destination()
│   │   ├── get_partition()
│   │   ├── assume_role()
│   │   └── create_kms_key()
│   │       └── get_partition()
│   ├── enable_guardduty_master()
│   │   └── boto3.client('guardduty')
│   └── enable_guardduty_member()
│       └── chunks()
├── disable_guardduty_member()            [Delete]
│   └── assume_role()
└── disable_guardduty_master()            [Delete]
```

---

## CloudFormation Template: `enable-guardduty.yaml`

### Parameters

| Parameter | Type | Constraints | Description |
|---|---|---|---|
| `OrganizationId` | String | 12 chars, pattern `^[o][\-][a-z0-9]{10}$` | AWS Organizations ID |
| `GuardDutyMasterAccountId` | String | 12 digits, pattern `^[0-9]{12}$` | Delegated admin account ID |
| `LogArchiveAccountId` | String | 12 digits, pattern `^[0-9]{12}$` | Log Archive account ID for S3 bucket |
| `S3SourceBucket` | String | — | S3 bucket containing Lambda code |
| `S3Key` | String | — | S3 key path to Lambda ZIP |
| `RoleToAssume` | String | Default: `AWSControlTowerExecution` | IAM role for cross-account access |

### Resources

| # | Logical ID | Type | Description |
|---|---|---|---|
| 1 | `CustomResourceEnableGuardDuty` | `Custom::EnableGuardDuty` | Triggers Lambda on stack create/update/delete |
| 2 | `LambdaLogGroup` | `AWS::Logs::LogGroup` | CloudWatch log group (90-day retention) |
| 3 | `LambdaEnableGuardDuty` | `AWS::Lambda::Function` | Lambda function (Python 3.12, 256MB, 600s timeout, x86_64) |
| 4 | `LambdaRoleEnableGuardDuty` | `AWS::IAM::Role` | IAM service role with inline policies (DeletionPolicy: Retain) |
| 5 | `LifeCycleRuleGuardDuty` | `AWS::Events::Rule` | EventBridge rule for `CreateManagedAccount` events |
| 6 | `PermissionForCTEventToInvokeLambda` | `AWS::Lambda::Permission` | Permission for EventBridge to invoke Lambda |

### Resource Dependency Chain

```
LambdaRoleEnableGuardDuty (IAM Role)
    └── LambdaEnableGuardDuty (Lambda Function)  [uses !GetAtt Role.Arn]
        ├── CustomResourceEnableGuardDuty (Custom Resource)  [uses !GetAtt Lambda.Arn]
        ├── LambdaLogGroup (Log Group)  [references function name]
        ├── LifeCycleRuleGuardDuty (EventBridge Rule)  [uses !GetAtt Lambda.Arn]
        └── PermissionForCTEventToInvokeLambda (Lambda Permission)  [uses !GetAtt Lambda.Arn + Rule.Arn]
```

---

## CloudFormation Parameters File: `enable-guardduty.json`

A JSON array of 6 parameter key-value pairs for CfCT deployment. All values are empty strings except `RoleToAssume` which defaults to `AWSControlTowerExecution`.

---

## Related Documentation

- [Project Overview](../project-overview.md)
- [Interfaces](interfaces.md)
- [Data Models](data-models.md)
- [Modules](modules.md)
- [Dependencies](../architecture/dependencies.md)
