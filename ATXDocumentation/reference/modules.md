# Modules — CfCT-Amazon-GuardDuty

> **Source:** Project root directory structure

---

## Module Organization

This project uses a **single-file Lambda module** with supporting CloudFormation infrastructure files. There are no Python packages, no multi-module structure, and no external module system.

---

## Module Map

```
CfCT-Amazon-GuardDuty/
│
├── lambda/
│   └── index.py              ← Application Module (Python)
│                                 13 functions, 605 lines
│                                 Entry point: lambda_handler()
│
├── enable-guardduty.yaml     ← Infrastructure Module (CloudFormation)
│                                 6 resources, 6 parameters
│                                 174 lines
│
├── enable-guardduty.json     ← Configuration Module (JSON)
│                                 6 parameter key-value pairs
│                                 25 lines
│
├── readme.md                 ← Documentation Module
│                                 96 lines
│
├── diagrams/                 ← Visual Documentation
│   ├── aws-guardduty.png
│   └── aws-guardduty.vsdx
│
└── guardduty.zip             ← Deployment Artifact
                                 Pre-built Lambda package
```

---

## 1. Application Module: `lambda/index.py`

**Type:** Python module
**Role:** Contains all application business logic
**Entry Point:** `lambda_handler(event, context)`

### Import Structure
```python
# Standard Library
import json                             # JSON serialization for policies
import logging                          # Structured logging
import os                               # Environment variable access
from typing import Any                  # Type annotations

# Third-Party
import boto3                            # AWS SDK for Python
import cfnresponse                      # CloudFormation response helper
from botocore.exceptions import ClientError  # AWS API error handling
```

### Internal Organization (by responsibility)

| Responsibility | Functions |
|---|---|
| **Entry Point / Routing** | `lambda_handler()` |
| **Workflow Orchestration** | `_enable_guardduty_workflow()` |
| **Infrastructure Discovery** | `get_partition()`, `get_control_tower_regions()`, `get_all_accounts()` |
| **Cross-Account Access** | `assume_role()` |
| **S3 Management** | `create_s3_destination()` |
| **KMS Management** | `create_kms_key()` |
| **GuardDuty Enable** | `enable_guardduty_master()`, `enable_guardduty_member()` |
| **GuardDuty Disable** | `disable_guardduty_master()`, `disable_guardduty_member()` |
| **Utilities** | `chunks()` |

---

## 2. Infrastructure Module: `enable-guardduty.yaml`

**Type:** CloudFormation template (YAML)
**Role:** Defines all AWS resources for deployment
**Format Version:** `2010-09-09`

### Parameters → Code Mapping

| CFN Parameter | → Environment Variable | → Python Variable |
|---|---|---|
| `GuardDutyMasterAccountId` | `GUARDDUTY_MASTER_ACCOUNT_ID` | `guardduty_master_account_id` |
| `LogArchiveAccountId` | `LOG_ARCHIVE_ACCOUNT_ID` | `log_archive_account_id` |
| `RoleToAssume` | `ROLE_TO_ASSUME` | `role_to_assume` |

### Resources Defined

| Resource | Type | Depends On |
|---|---|---|
| `LambdaRoleEnableGuardDuty` | `AWS::IAM::Role` | — |
| `LambdaEnableGuardDuty` | `AWS::Lambda::Function` | `LambdaRoleEnableGuardDuty` |
| `CustomResourceEnableGuardDuty` | `Custom::EnableGuardDuty` | `LambdaEnableGuardDuty` |
| `LambdaLogGroup` | `AWS::Logs::LogGroup` | — |
| `LifeCycleRuleGuardDuty` | `AWS::Events::Rule` | `LambdaEnableGuardDuty` |
| `PermissionForCTEventToInvokeLambda` | `AWS::Lambda::Permission` | `LambdaEnableGuardDuty`, `LifeCycleRuleGuardDuty` |

---

## 3. Configuration Module: `enable-guardduty.json`

**Type:** JSON parameter file
**Role:** Provides deployment-specific values for the CloudFormation template
**Usage:** Deployed via CfCT to the `/parameters` folder

```json
[
  {"ParameterKey": "OrganizationId", "ParameterValue": ""},
  {"ParameterKey": "GuardDutyMasterAccountId", "ParameterValue": ""},
  {"ParameterKey": "LogArchiveAccountId", "ParameterValue": ""},
  {"ParameterKey": "S3SourceBucket", "ParameterValue": ""},
  {"ParameterKey": "S3Key", "ParameterValue": ""},
  {"ParameterKey": "RoleToAssume", "ParameterValue": "AWSControlTowerExecution"}
]
```

---

## Module Dependencies

```mermaid
graph LR
    CFN["enable-guardduty.yaml<br/>(Infrastructure)"]
    Params["enable-guardduty.json<br/>(Configuration)"]
    Lambda["lambda/index.py<br/>(Application)"]
    ZIP["guardduty.zip<br/>(Deployment Artifact)"]

    Params -->|"parameter values"| CFN
    CFN -->|"deploys & configures"| Lambda
    ZIP -->|"bundles"| Lambda
    CFN -->|"environment variables"| Lambda
```

---

## Related Documentation

- [Program Structure](program-structure.md)
- [Interfaces](interfaces.md)
- [Dependencies](../architecture/dependencies.md)
- [Project Overview](../project-overview.md)
