# Project Overview — CfCT-Amazon-GuardDuty

## Summary

This project provides an automated solution for enabling and managing **Amazon GuardDuty** across all accounts in an **AWS Organization** integrated with **AWS Control Tower**. It is designed to be deployed via **Customizations for Control Tower (CfCT)** as a CloudFormation StackSet, using a Lambda function to orchestrate multi-account, multi-region GuardDuty configuration.

The solution was adapted from the [AWS Service Catalog Reference Architectures](https://s3.amazonaws.com/aws-service-catalog-reference-architectures/security/guardduty/deploy_guardduty.yml) with several enhancements for region-aware deployment, proper encryption, access logging, and lifecycle management.

---

## Project Inventory

| File / Directory | Type | Lines | Description |
|---|---|---|---|
| `lambda/index.py` | Python 3.12 | 605 | Main Lambda function — orchestrates GuardDuty enablement/disablement across accounts and regions |
| `enable-guardduty.yaml` | CloudFormation (YAML) | 174 | CloudFormation template defining all AWS resources (Lambda, IAM Role, EventBridge Rule, Custom Resource) |
| `enable-guardduty.json` | JSON | 25 | CloudFormation parameters file with 6 parameters for deployment configuration |
| `readme.md` | Markdown | 96 | Project documentation covering architecture, pre-requisites, installation, and change history |
| `diagrams/aws-guardduty.png` | PNG Image | — | Architecture diagram (visual) |
| `diagrams/aws-guardduty.vsdx` | Visio | — | Architecture diagram (editable source) |
| `guardduty.zip` | ZIP Archive | — | Lambda deployment package (pre-built) |
| `.gitignore` | Config | — | Git ignore rules |
| `build.log` | Log | — | Build output log |

**Total Source Lines of Code:** ~804 (Python + YAML + JSON)

---

## Technologies and Frameworks

### Programming Languages
- **Python 3.12** — Lambda function runtime

### AWS Services Integrated
| AWS Service | Usage |
|---|---|
| **AWS Lambda** | Core compute — orchestration engine |
| **Amazon GuardDuty** | Target security service being configured |
| **AWS CloudFormation** | Infrastructure as Code — deployment and lifecycle management |
| **AWS Organizations** | Multi-account management — account enumeration |
| **AWS STS** | Cross-account role assumption |
| **AWS KMS** | Encryption key management for GuardDuty findings |
| **Amazon S3** | Publishing destination for GuardDuty findings |
| **Amazon EventBridge** | Event-driven trigger for new account enrollment |
| **Amazon CloudWatch Logs** | Lambda function logging |
| **AWS Control Tower** | Governance framework — region discovery and account vending |

### Libraries and Dependencies
| Library | Type | Version | Purpose |
|---|---|---|---|
| `boto3` | External (AWS SDK) | Not pinned | AWS API interactions |
| `cfnresponse` | External | Not pinned | CloudFormation Custom Resource response helper |
| `botocore` | Transitive (via boto3) | Not pinned | Low-level AWS SDK exceptions (`ClientError`) |
| `json` | Standard Library | — | JSON serialization/deserialization |
| `logging` | Standard Library | — | Structured logging |
| `os` | Standard Library | — | Environment variable access |
| `typing` | Standard Library | — | Type annotations (`Any`) |

### Deployment Model
- **Customizations for Control Tower (CfCT)** — StackSet-based deployment to the Management Account
- **CloudFormation Custom Resource** — Triggers Lambda on stack create/update/delete
- **EventBridge Rule** — Triggers Lambda on `CreateManagedAccount` lifecycle events

---

## Key Design Decisions

1. **Region-aware deployment**: Only enables GuardDuty in Control Tower governed regions (not all AWS regions) to control costs and respect SCP boundaries
2. **Delegated admin pattern**: Configures a designated Security Account as the GuardDuty delegated administrator
3. **Centralized findings storage**: Publishes GuardDuty findings to an encrypted S3 bucket in the Log Archive Account
4. **KMS encryption with rotation**: Creates a dedicated KMS key with automatic rotation for findings encryption
5. **Idempotent operations**: Handles pre-existing resources gracefully (buckets, detectors, KMS keys)
6. **Batch processing**: Processes member accounts in chunks of 50 to respect API limits
7. **Full lifecycle support**: Supports Create, Update, and Delete operations including complete GuardDuty disablement
8. **New account automation**: Automatically enrolls new accounts via EventBridge Control Tower lifecycle events

---

## Related Documentation

- [Architecture Overview](architecture/system-overview.md)
- [Component Details](architecture/components.md)
- [Technical Debt Report](technical-debt-report.md)
- [Program Structure](reference/program-structure.md)
