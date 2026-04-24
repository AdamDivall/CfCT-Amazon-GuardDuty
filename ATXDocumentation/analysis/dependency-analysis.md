# Dependency Analysis

> **Related**: [Dependencies (Architecture)](../architecture/dependencies.md) | [Code Metrics](./code-metrics.md) | [API Reference](../reference/api-reference.md) | [Tech Debt](./tech-debt.md)

## 1. Internal Function Dependency Graph

### Enable Flow Call Chain
```
lambda_handler(event, context)
    │
    ├──▶ get_control_tower_regions()
    │         └──▶ boto3.client('cloudformation').list_stack_instances()
    │
    ├──▶ assume_role(guardduty_master_account_id, role_to_assume)
    │         └──▶ boto3.client('sts').assume_role()
    │
    ├──▶ get_all_accounts()
    │         └──▶ boto3.client('organizations').list_accounts()  [paginated]
    │
    ├──▶ create_s3_destination(guardduty_master_account_session)
    │         ├──▶ assume_role(log_archive_account_id, role_to_assume)
    │         └──▶ create_kms_key(sts_session, bucket_region)
    │
    ├──▶ enable_guardduty_master(region)  [per region]
    │
    └──▶ enable_guardduty_member(session, region, dest_props, accounts)  [per region]
              └──▶ chunks(details, 50)
```

### Disable Flow Call Chain
```
lambda_handler(event, context)
    │
    ├──▶ get_control_tower_regions()
    ├──▶ assume_role(guardduty_master_account_id, role_to_assume)
    ├──▶ get_all_accounts()
    │
    ├──▶ disable_guardduty_member(session, region, accounts)  [per region]
    │         └──▶ assume_role(account['Id'], role_to_assume)  [per account]
    │
    └──▶ disable_guardduty_master()
```

### Function Dependency Matrix

| Caller ↓ / Callee → | `assume_role` | `get_ct_regions` | `get_all_accounts` | `create_s3_dest` | `create_kms_key` | `enable_gd_master` | `enable_gd_member` | `disable_gd_master` | `disable_gd_member` | `chunks` |
|---|---|---|---|---|---|---|---|---|---|---|
| `lambda_handler` | ✅ | ✅ | ✅ | ✅ | | ✅ | ✅ | ✅ | ✅ | |
| `create_s3_destination` | ✅ | | | | ✅ | | | | | |
| `enable_guardduty_member` | | | | | | | | | | ✅ |
| `disable_guardduty_member` | ✅ | | | | | | | | | |

---

## 2. External Library Dependencies

### Python Imports

| Library | Type | Import Statement | Usage |
|---|---|---|---|
| `boto3` | AWS SDK | `import boto3` | All AWS service interactions |
| `json` | Standard Library | `import json` | Policy document serialization |
| `os` | Standard Library | `import os` | Environment variable access |
| `cfnresponse` | AWS Lambda Built-in | `import cfnresponse` | CloudFormation Custom Resource responses |
| `botocore.exceptions.ClientError` | AWS SDK (sub-package) | `from botocore.exceptions import ClientError` | AWS error handling |

### Dependency Characteristics

| Library | Version Pinned | Source | Upgrade Path |
|---|---|---|---|
| boto3 | ❌ No | Lambda runtime bundled | Pin via requirements.txt or Lambda Layer |
| json | N/A | Python standard library | Maintained with Python version |
| os | N/A | Python standard library | Maintained with Python version |
| cfnresponse | ❌ No | Lambda runtime bundled | Consider `crhelper` migration |
| botocore | ❌ No | Lambda runtime (boto3 dependency) | Follows boto3 version |

---

## 3. AWS Service Dependency Graph

```
                    ┌─────────────┐
                    │   Lambda    │
                    │  (index.py) │
                    └──────┬──────┘
                           │
           ┌───────────────┼───────────────┐
           │               │               │
           ▼               ▼               ▼
    ┌─────────────┐ ┌─────────────┐ ┌──────────────┐
    │     STS     │ │   Orgs      │ │ CloudFormation│
    │ AssumeRole  │ │ ListAccts   │ │ ListStackInst │
    └──────┬──────┘ └─────────────┘ └──────────────┘
           │
     ┌─────┼─────┬─────────────┐
     │     │     │             │
     ▼     ▼     ▼             ▼
  ┌─────┐┌─────┐┌─────┐  ┌──────────┐
  │ GD  ││ S3  ││ KMS │  │ GD (Mbr) │
  │Mgmt ││Logs ││Keys │  │ Member   │
  │Acct ││Acct ││(GD) │  │ Accounts │
  └─────┘└─────┘└─────┘  └──────────┘
```

### Service Dependency Details

| Service | Dependency Type | Required? | Failure Impact |
|---|---|---|---|
| AWS Lambda | Runtime | Critical | No execution |
| AWS STS | Authentication | Critical | Cannot access any cross-account resources |
| Amazon GuardDuty | Target service | Critical | Cannot configure threat detection |
| Amazon S3 | Storage | Critical | Cannot store findings |
| AWS KMS | Encryption | Critical | Cannot encrypt findings |
| AWS Organizations | Account enumeration | Critical | Cannot discover member accounts |
| AWS CloudFormation | Region discovery | High | Falls back to hardcoded regions |
| Amazon EventBridge | Trigger (new accounts) | Medium | New accounts not auto-enrolled |

---

## 4. Infrastructure Dependencies

### Pre-requisite Dependencies (Must exist before deployment)

```
┌─────────────────────────────────────────────────────────┐
│ AWS Control Tower (fully deployed)                      │
│   ├── AWSControlTowerBP-BASELINE-CLOUDWATCH StackSet    │
│   ├── AWSControlTowerExecution role (all accounts)      │
│   ├── Log Archive Account                               │
│   ├── Audit/Security Account (recommended for GD admin) │
│   └── CreateManagedAccount lifecycle events              │
│                                                          │
│ Customizations for Control Tower (CfCT) solution         │
│   ├── manifest.yaml configuration                        │
│   └── StackSet deployment pipeline                       │
│                                                          │
│ S3 Bucket with Lambda Code                               │
│   └── guardduty.zip uploaded to specified location        │
└─────────────────────────────────────────────────────────┘
```

### Runtime Dependencies (Required during execution)

| Dependency | Description | Failure Mode |
|---|---|---|
| Lambda Python 3.9 runtime | Execution environment | Function fails to invoke |
| AWSControlTowerExecution role | Cross-account access | Role assumption fails |
| Network connectivity | AWS API access | API calls timeout |
| IAM permissions (Lambda role) | Authorization | AccessDenied errors |
| CloudFormation service | Custom Resource callback | Stack operations hang |

---

## 5. Dependency Risk Assessment

| Risk | Severity | Description |
|---|---|---|
| Single point of failure (monolithic Lambda) | **Medium** | All operations depend on one function |
| STS credential lifetime | **Medium** | Single session used across all operations |
| Control Tower StackSet dependency | **Medium** | Region discovery fails if StackSet unavailable |
| No dependency version pinning | **Medium** | Runtime behavior varies with Lambda updates |
| Deprecated API parameters | **High** | `DataSources` parameter may be removed |
| Python 3.9 EOL | **High** | Runtime may lose Lambda support |
