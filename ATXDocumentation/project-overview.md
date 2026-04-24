# Project Overview — CfCT Amazon GuardDuty Integration

> **Related**: [README (Navigation)](./README.md) | [System Overview](./architecture/system-overview.md) | [Technical Debt Report](./technical-debt-report.md)

## Purpose

The **CfCT Amazon GuardDuty** integration is a serverless security automation solution that deploys and configures Amazon GuardDuty across all AWS accounts in an AWS Organization managed by AWS Control Tower. It automates threat detection setup, centralized findings storage, and new account onboarding through Customizations for Control Tower (CfCT).

## Key Features

| Feature | Description |
|---|---|
| **Region-Aware Deployment** | Enables GuardDuty only in Control Tower governed regions (not all regions), reducing costs and aligning with governance boundaries |
| **Delegated Administration** | Delegates GuardDuty management to a dedicated security account (recommended: Audit Account) |
| **Centralized Findings** | Stores all GuardDuty findings in a centralized S3 bucket in the Log Archive Account with KMS encryption |
| **S3 Protection** | Enables GuardDuty S3 data event monitoring for all member accounts |
| **EKS Audit Logs** | Enables EKS Kubernetes audit log monitoring across the organization |
| **Automated Onboarding** | New accounts created via Control Tower Account Factory are automatically enrolled in GuardDuty |
| **Clean Teardown** | Stack deletion properly disables GuardDuty across all accounts while retaining findings for compliance |
| **Security Best Practices** | KMS encryption, HTTPS enforcement, S3 versioning, access logging, and key rotation |

## Technology Stack

| Layer | Technology |
|---|---|
| **Compute** | AWS Lambda (Python 3.9, 256 MB, 600s timeout) |
| **Infrastructure** | AWS CloudFormation (Custom Resource pattern) |
| **Deployment** | Customizations for Control Tower (CfCT) via StackSets |
| **Event Handling** | Amazon EventBridge (Control Tower lifecycle events) |
| **Threat Detection** | Amazon GuardDuty (Detectors, Members, Publishing Destinations) |
| **Encryption** | AWS KMS (Customer-Managed Key with rotation) |
| **Storage** | Amazon S3 (Encrypted findings bucket with versioning) |
| **Cross-Account** | AWS STS (AssumeRole with AWSControlTowerExecution) |
| **Account Management** | AWS Organizations (Account enumeration) |

## Codebase Summary

| Metric | Value |
|---|---|
| **Total Lines of Code** | ~810 (Python + CloudFormation + JSON + Markdown) |
| **Source Code** | 587 lines (Python + CloudFormation) |
| **Python Functions** | 11 functions in `lambda/index.py` |
| **CloudFormation Resources** | 5 resources in `enable-guardduty.yaml` |
| **AWS API Calls** | 28 distinct API calls across 7 services |
| **External Dependencies** | 5 (boto3, botocore, cfnresponse, json, os) |

## Project File Structure

```
CfCT-Amazon-GuardDuty/
├── lambda/
│   └── index.py                  # Main Lambda function (11 functions)
├── enable-guardduty.yaml          # CloudFormation template (5 resources, 6 parameters)
├── enable-guardduty.json          # Parameter file (6 key-value pairs)
├── guardduty.zip                  # Pre-packaged Lambda deployment artifact
├── diagrams/
│   ├── aws-guardduty.png          # Architecture diagram
│   └── aws-guardduty.vsdx         # Visio source
├── readme.md                      # Original project documentation
└── ATXDocumentation/              # Comprehensive analysis documentation
```

## Architecture Summary

The solution deploys in the **AWS Control Tower Management Account** and orchestrates GuardDuty configuration across 4 account types:

1. **Management Account**: Hosts Lambda function, creates detectors, delegates admin
2. **GuardDuty Master Account** (Delegated Admin): Manages GuardDuty configuration, KMS keys, publishing destinations
3. **Log Archive Account**: Hosts S3 findings bucket with encryption and access logging
4. **Member Accounts**: Automatically enrolled with GuardDuty detectors and S3/EKS protection

## Technical Debt Highlights

| Item | Severity | Impact |
|---|---|---|
| Python 3.9 runtime (EOL) | **High** | Security vulnerabilities; eventual Lambda deprecation |
| Deprecated GuardDuty `DataSources` API | **High** | May break with future SDK updates |
| Broad exception handling (7 instances) | **Medium** | Silent failures; difficult debugging |
| Duplicated enable logic | **Medium** | Maintenance burden; divergence risk |
| No S3 public access block | **Medium** | Security gap |

**Recommended Transformation**: `AWS/python-version-upgrade` (Python 3.9 → 3.12)

## Adaptations from Original Source

This project was adapted from the [AWS Service Catalog Reference Architecture](https://s3.amazonaws.com/aws-service-catalog-reference-architectures/security/guardduty/deploy_guardduty.yml) with the following improvements:

1. Region-aware deployment (only CT governed regions)
2. ACTIVE account filtering
3. S3 Protection enabled for delegated admin
4. Clean teardown with member detector deletion
5. KMS encryption for S3 bucket default encryption
6. S3 access logging and versioning
7. KMS key rotation
8. EventBridge integration for new account onboarding
9. EKS audit log monitoring
