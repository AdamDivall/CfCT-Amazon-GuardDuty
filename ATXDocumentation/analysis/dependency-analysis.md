# Dependency Analysis — CfCT-Amazon-GuardDuty

> **Sources:** [`lambda/index.py`](../../lambda/index.py) | [`enable-guardduty.yaml`](../../enable-guardduty.yaml)

---

## 1. Dependency Overview

This project has a minimal dependency footprint with 2 direct external Python dependencies (`boto3`, `cfnresponse`) and relies heavily on 6+ AWS services at runtime. The CloudFormation template defines 6 resources with inter-resource dependencies.

---

## 2. Python Module Import Graph

```mermaid
graph TD
    A[lambda/index.py] --> B[boto3]
    A --> C[json]
    A --> D[logging]
    A --> E[os]
    A --> F["typing (Any)"]
    A --> G[cfnresponse]
    A --> H["botocore.exceptions (ClientError)"]
    B --> I[botocore]
    B --> J[jmespath]
    B --> K[s3transfer]
    I --> L[urllib3]
    I --> M[python-dateutil]
```

---

## 3. Internal Function Dependency Matrix

| Function (Caller →) | get_partition | assume_role | get_control_tower_regions | get_all_accounts | create_s3_destination | create_kms_key | enable_guardduty_master | enable_guardduty_member | chunks | disable_guardduty_master | disable_guardduty_member | _enable_guardduty_workflow |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **lambda_handler** | | ✓ | ✓ | ✓ | | | | | | ✓ | ✓ | ✓ |
| **_enable_guardduty_workflow** | | | | | ✓ | | ✓ | ✓ | | | | |
| **create_s3_destination** | ✓ | ✓ | | | | ✓ | | | | | | |
| **create_kms_key** | ✓ | | | | | | | | | | | |
| **assume_role** | ✓ | | | | | | | | | | | |
| **enable_guardduty_member** | | | | | | | | | ✓ | | | |
| **disable_guardduty_member** | | ✓ | | | | | | | | | | |

---

## 4. AWS SDK Client Creation Map

| Function | Client | Service | Region | Session Type |
|---|---|---|---|---|
| `get_partition()` | `sts` | AWS STS | Default | Default boto3 |
| `lambda_handler()` | `Session()` | — | — | Default (for available regions) |
| `get_control_tower_regions()` | `cloudformation` | CloudFormation | Default | Default boto3 |
| `assume_role()` | `sts` | AWS STS | Default | Default boto3 |
| `get_all_accounts()` | `organizations` | Organizations | Default | Default boto3 |
| `create_s3_destination()` | `sts`, `s3` | STS, S3 | Default | Log Archive session |
| `create_kms_key()` | `kms` | KMS | Specified region | GuardDuty Master session |
| `enable_guardduty_master()` | `guardduty` | GuardDuty | Specified region | Default boto3 (Mgmt Acct) |
| `enable_guardduty_member()` | `guardduty` | GuardDuty | Specified region | GuardDuty Master session |
| `disable_guardduty_master()` | `guardduty` | GuardDuty | Default | Default boto3 (Mgmt Acct) |
| `disable_guardduty_member()` | `guardduty` | GuardDuty | Specified region | GuardDuty Master session + per-member sessions |

---

## 5. CloudFormation Resource Dependency Graph

```mermaid
graph TD
    IAMRole["LambdaRoleEnableGuardDuty<br/>(AWS::IAM::Role)"]
    Lambda["LambdaEnableGuardDuty<br/>(AWS::Lambda::Function)"]
    Custom["CustomResourceEnableGuardDuty<br/>(Custom::EnableGuardDuty)"]
    LogGroup["LambdaLogGroup<br/>(AWS::Logs::LogGroup)"]
    EventRule["LifeCycleRuleGuardDuty<br/>(AWS::Events::Rule)"]
    Permission["PermissionForCTEventToInvokeLambda<br/>(AWS::Lambda::Permission)"]

    IAMRole -->|"!GetAtt Role.Arn"| Lambda
    Lambda -->|"!GetAtt Lambda.Arn"| Custom
    Lambda -->|"FunctionName reference"| LogGroup
    Lambda -->|"!GetAtt Lambda.Arn"| EventRule
    Lambda -->|"!GetAtt Lambda.Arn"| Permission
    EventRule -->|"!GetAtt Rule.Arn"| Permission
```

---

## 6. External Dependency Health Assessment

| Dependency | Type | Version Pinned | Risk Level | Notes |
|---|---|---|---|---|
| `boto3` | Direct | ❌ No | Medium | Relies on Lambda runtime pre-installed version; no control over version |
| `cfnresponse` | Direct | ❌ No | Medium | Must be bundled in ZIP; no version tracking |
| `botocore` | Transitive | ❌ No | Low | Comes with boto3 in Lambda runtime |
| Python 3.12 | Runtime | ✓ Yes (in CFN) | Low | Current and supported runtime |

### Dependency Risk Summary

- **No `requirements.txt`**: Makes it impossible to reproduce exact dependency versions
- **No version pinning**: Both `boto3` and `cfnresponse` could introduce breaking changes
- **Lambda runtime coupling**: Relies on AWS-managed boto3 version in Lambda Python 3.12 runtime
- **ZIP deployment**: `guardduty.zip` is pre-built with no documented build process for dependency inclusion

---

## 7. Data Flow Between Components

```
CloudFormation Stack Operation / EventBridge Event
    │
    ▼
Lambda Handler (Management Account)
    │
    ├── Organizations API ──► List Active Accounts
    ├── CloudFormation API ──► List Control Tower Regions
    ├── STS API ──► Assume Role into GuardDuty Master Account
    │
    ├──[Enable Path]──►
    │   ├── S3 API (Log Archive Acct) ──► Create/Configure Bucket
    │   ├── KMS API (GD Master Acct) ──► Create/Retrieve Key
    │   ├── GuardDuty API (Mgmt Acct) ──► Create Detector + Delegate Admin
    │   └── GuardDuty API (GD Master Acct) ──► Configure Publishing, Features, Members
    │
    └──[Disable Path]──►
        ├── GuardDuty API (Member Accts) ──► Delete Detectors
        └── GuardDuty API (Mgmt Acct) ──► Remove Delegated Admin
```

---

## Related Documentation

- [Architecture Dependencies](../architecture/dependencies.md)
- [Security Patterns](security-patterns.md)
- [API Reference](../reference/api-reference.md)
- [Component Details](../architecture/components.md)
