# Dependencies

> **Related**: [System Overview](./system-overview.md) | [Components](./components.md) | [Dependency Analysis](../analysis/dependency-analysis.md) | [Technical Debt Report](../technical-debt-report.md)

## 1. Internal Dependencies (Function Call Graph)

### Enable Path (CloudFormation Create/Update or EventBridge)
```
lambda_handler()
  ├── get_control_tower_regions()          # Discover governed regions
  ├── assume_role(master_account_id, role) # Get GD master session
  ├── get_all_accounts()                   # List org accounts
  ├── create_s3_destination(session)       # Setup S3 bucket + policy
  │     ├── assume_role(log_archive_id, role)  # Get log archive session
  │     └── create_kms_key(session, region)    # Create encryption key
  ├── enable_guardduty_master(region)      # Setup detector + delegate admin
  └── enable_guardduty_member(session, region, dest_props, accounts)
        └── chunks(details, 50)            # Batch accounts for API calls
```

### Disable Path (CloudFormation Delete)
```
lambda_handler()
  ├── get_control_tower_regions()
  ├── assume_role(master_account_id, role)
  ├── get_all_accounts()
  ├── disable_guardduty_member(session, region, accounts)
  │     └── assume_role(account_id, role)  # Per-account role assumption
  └── disable_guardduty_master()
```

---

## 2. External Library Dependencies

| Library | Source | Usage | Location |
|---|---|---|---|
| `boto3` | AWS SDK (Lambda bundled) | All AWS API calls | `lambda/index.py`, line 1 |
| `json` | Python standard library | JSON serialization (bucket/KMS policies) | `lambda/index.py`, line 2 |
| `os` | Python standard library | Environment variable access | `lambda/index.py`, line 3 |
| `cfnresponse` | AWS-provided (Lambda bundled) | CloudFormation Custom Resource responses | `lambda/index.py`, line 4 |
| `botocore.exceptions.ClientError` | botocore (boto3 dependency) | AWS error handling | `lambda/index.py`, line 5 |

**Note**: No `requirements.txt`, `Pipfile`, or dependency management file exists. All dependencies are provided by the AWS Lambda Python 3.9 runtime.

---

## 3. AWS Service Dependencies

| AWS Service | API Calls Used | Account Context |
|---|---|---|
| **AWS Lambda** | (invoked by CloudFormation/EventBridge) | Management Account |
| **AWS STS** | `assume_role`, `get_caller_identity` | Management Account → Cross-account |
| **Amazon GuardDuty** | `create_detector`, `list_detectors`, `enable_organization_admin_account`, `list_organization_admin_accounts`, `create_publishing_destination`, `list_publishing_destinations`, `update_publishing_destination`, `update_detector`, `update_organization_configuration`, `create_members`, `update_member_detectors`, `disable_organization_admin_account`, `delete_detector` | Management + Master Account |
| **Amazon S3** | `create_bucket`, `put_bucket_policy`, `put_bucket_encryption`, `put_bucket_versioning`, `put_bucket_logging` | Log Archive Account |
| **AWS KMS** | `describe_key`, `create_key`, `create_alias`, `enable_key_rotation` | Master Account |
| **AWS Organizations** | `list_accounts` | Management Account |
| **AWS CloudFormation** | `list_stack_instances` | Management Account |
| **Amazon EventBridge** | (event source, configured via CFN) | Management Account |

---

## 4. Infrastructure Dependencies

| Dependency | Type | Required | Description |
|---|---|---|---|
| **AWS Control Tower** | Service | Yes | Must be deployed; provides governance structure and lifecycle events |
| **CfCT (Customizations for Control Tower)** | Solution | Yes | Deployment mechanism; manages StackSets for the CloudFormation template |
| **`AWSControlTowerExecution` IAM Role** | IAM | Yes | Pre-created by Control Tower in all member accounts; used for cross-account access |
| **`AWSControlTowerBP-BASELINE-CLOUDWATCH` StackSet** | CloudFormation | Yes | Used to discover Control Tower governed regions |
| **Control Tower Log Archive Account** | Account | Yes | Target for S3 findings bucket |
| **Control Tower Audit/Security Account** | Account | Recommended | Recommended as GuardDuty delegated admin |
| **S3 Bucket for Lambda Code** | Storage | Yes | Must pre-exist with `guardduty.zip` uploaded |
| **Control Tower `CreateManagedAccount` Event** | EventBridge | Yes | Triggers new account onboarding |

---

## 5. Dependency Version Matrix

| Component | Specified Version | Latest Available | Status |
|---|---|---|---|
| Python Runtime | 3.9 | 3.13 | ⚠️ EOL — Upgrade recommended |
| boto3 | Lambda-bundled (unspecified) | Latest | ⚠️ Not pinned |
| cfnresponse | Lambda-bundled (unspecified) | N/A | ⚠️ Limited functionality |
| CloudFormation Template | 2010-09-09 | 2010-09-09 | ✅ Current (only version) |
| Lambda Architecture | x86_64 | arm64 available | ℹ️ arm64 recommended for cost savings |

---

## 6. Cross-Account Dependency Map

```
Management Account
  │
  │ STS AssumeRole: AWSControlTowerExecution
  ├──────────────────────▶ GuardDuty Master Account (Delegated Admin)
  │                          │ KMS: create_key, create_alias, describe_key, enable_key_rotation
  │                          │ GuardDuty: create_detector, create_publishing_destination,
  │                          │            update_detector, update_organization_configuration,
  │                          │            create_members, update_member_detectors
  │                          │
  │ STS AssumeRole: AWSControlTowerExecution
  ├──────────────────────▶ Log Archive Account
  │                          │ S3: create_bucket, put_bucket_policy, put_bucket_encryption,
  │                          │     put_bucket_versioning, put_bucket_logging
  │                          │ STS: get_caller_identity
  │                          │
  │ STS AssumeRole: AWSControlTowerExecution (disable path only)
  └──────────────────────▶ Each Member Account
                             │ GuardDuty: list_detectors, delete_detector
```
