# Program Structure

> **Related**: [Components](../architecture/components.md) | [Interfaces](./interfaces.md) | [Data Models](./data-models.md) | [API Reference](./api-reference.md)

## Repository File Hierarchy

```
CfCT-Amazon-GuardDuty/
│
├── lambda/
│   └── index.py                    # Main Lambda function (399 lines)
│                                    #   11 functions, 3 module-level variables
│
├── enable-guardduty.yaml            # CloudFormation template (157 lines)
│                                    #   6 parameters, 5 resources
│
├── enable-guardduty.json            # Parameter file (31 lines)
│                                    #   6 parameter key-value pairs
│
├── guardduty.zip                    # Pre-built Lambda deployment package
│
├── diagrams/
│   ├── aws-guardduty.png            # Architecture diagram (PNG)
│   └── aws-guardduty.vsdx          # Architecture diagram (Visio)
│
└── readme.md                        # Project documentation (~223 lines)
```

## Lambda Function Structure (`lambda/index.py`)

### Module-Level Variables (Lines 7-10)
```
guardduty_master_account_id    ← os.environ['GUARDDUTY_MASTER_ACCOUNT_ID']
log_archive_account_id         ← os.environ['LOG_ARCHIVE_ACCOUNT_ID']
role_to_assume                 ← os.environ['ROLE_TO_ASSUME']
```

### Function Map

| # | Function | Line Start | Line End | LOC | Calls |
|---|---|---|---|---|---|
| 1 | `lambda_handler` | 12 | 90 | 78 | `get_control_tower_regions`, `assume_role`, `get_all_accounts`, `create_s3_destination`, `enable_guardduty_master`, `enable_guardduty_member`, `disable_guardduty_member`, `disable_guardduty_master`, `cfnresponse.send` |
| 2 | `get_control_tower_regions` | 92 | 108 | 16 | `boto3.client('cloudformation').list_stack_instances` |
| 3 | `assume_role` | 110 | 132 | 22 | `boto3.client('sts').assume_role`, `boto3.Session` |
| 4 | `get_all_accounts` | 134 | 155 | 21 | `boto3.client('organizations').list_accounts` |
| 5 | `create_s3_destination` | 157 | 254 | 97 | `assume_role`, `create_kms_key`, `s3_client.create_bucket`, `s3_client.put_bucket_policy`, `s3_client.put_bucket_encryption`, `s3_client.put_bucket_versioning`, `s3_client.put_bucket_logging` |
| 6 | `create_kms_key` | 256 | 315 | 59 | `kms_client.describe_key`, `kms_client.create_key`, `kms_client.create_alias`, `kms_client.enable_key_rotation` |
| 7 | `enable_guardduty_master` | 317 | 353 | 36 | `guardduty_client.list_detectors`, `guardduty_client.create_detector`, `guardduty_client.list_organization_admin_accounts`, `guardduty_client.enable_organization_admin_account` |
| 8 | `enable_guardduty_member` | 355 | 399+ | 44+ | `delegated_admin_client.list_detectors`, `list_publishing_destinations`, `create_publishing_destination`, `update_publishing_destination`, `update_detector`, `update_organization_configuration`, `create_members`, `update_member_detectors`, `chunks` |
| 9 | `chunks` | ~442 | ~444 | 3 | (generator — no external calls) |
| 10 | `disable_guardduty_master` | ~401 | ~413 | 12 | `guardduty_client.disable_organization_admin_account` |
| 11 | `disable_guardduty_member` | ~415 | ~440 | 25 | `assume_role`, `member_client.list_detectors`, `member_client.delete_detector` |

### Import Structure (Lines 1-5)
```python
import boto3                              # AWS SDK
import json                               # JSON serialization
import os                                 # Environment variables
import cfnresponse                        # CloudFormation Custom Resource response
from botocore.exceptions import ClientError  # AWS error type
```

## CloudFormation Template Structure (`enable-guardduty.yaml`)

### Parameters Section
```
OrganizationId            → String (validated pattern)
GuardDutyMasterAccountId  → String (12-digit validated)
LogArchiveAccountId       → String (12-digit validated)
S3SourceBucket            → String
S3Key                     → String
RoleToAssume              → String (default: AWSControlTowerExecution)
```

### Resources Section
```
CustomResourceEnableGuardDuty    → Custom::EnableGuardDuty
LambdaEnableGuardDuty           → AWS::Lambda::Function
LambdaRoleEnableGuardDuty       → AWS::IAM::Role
LifeCycleRuleGuardDuty          → AWS::Events::Rule
PermissionForCTEventToInvokeLambda → AWS::Lambda::Permission
```

### Resource Dependency Chain
```
LambdaRoleEnableGuardDuty  ← (no dependencies)
LambdaEnableGuardDuty      ← LambdaRoleEnableGuardDuty (Role)
CustomResourceEnableGuardDuty ← LambdaEnableGuardDuty (ServiceToken)
LifeCycleRuleGuardDuty     ← LambdaEnableGuardDuty (Target Arn)
PermissionForCTEventToInvokeLambda ← LambdaEnableGuardDuty + LifeCycleRuleGuardDuty
```
