# System Overview — CfCT-Amazon-GuardDuty

> **Sources:** [`lambda/index.py`](../../lambda/index.py) | [`enable-guardduty.yaml`](../../enable-guardduty.yaml)

---

## Architecture Summary

This project implements a **serverless, event-driven orchestration system** that automates Amazon GuardDuty deployment across all accounts in an AWS Organization managed by AWS Control Tower. The solution is designed for the **AWS Management Account** and orchestrates cross-account operations via STS role assumption.

---

## Technology Stack

| Layer | Technology | Version | Details |
|---|---|---|---|
| **Runtime** | Python | 3.12 | AWS Lambda managed runtime |
| **Compute** | AWS Lambda | — | 256 MB memory, 600s timeout, x86_64 |
| **SDK** | boto3 | Unpinned (Lambda-provided) | AWS SDK for Python |
| **IaC** | CloudFormation | 2010-09-09 | Template format version |
| **Deployment** | CfCT (Customizations for Control Tower) | — | StackSet-based deployment |
| **Event Bus** | Amazon EventBridge | — | Control Tower lifecycle event triggers |

---

## Deployment Model

```
┌─────────────────────────────────────────────────────┐
│  Customizations for Control Tower (CfCT)            │
│                                                     │
│  manifest.yaml                                      │
│  ├── templates/enable-guardduty.yaml                │
│  └── parameters/enable-guardduty.json               │
│                                                     │
│  Deployed as: CloudFormation StackSet               │
│  Target: Management Account                         │
│  Region: Control Tower Home Region                  │
└────────────────────┬────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────┐
│  Management Account (CT Home Region)                │
│                                                     │
│  ┌─────────────────────────────────────────┐        │
│  │ CloudFormation Stack                     │        │
│  │ ├── Lambda Function                      │        │
│  │ ├── IAM Role                             │        │
│  │ ├── Custom Resource                      │        │
│  │ ├── EventBridge Rule                     │        │
│  │ ├── Lambda Permission                    │        │
│  │ └── CloudWatch Log Group                 │        │
│  └─────────────────────────────────────────┘        │
└─────────────────────────────────────────────────────┘
```

---

## Architecture Style

**Serverless Event-Driven Architecture** with:
- **No persistent infrastructure** — Lambda function executes only when triggered
- **Dual trigger model** — CloudFormation Custom Resource (lifecycle) + EventBridge Rule (new accounts)
- **Multi-account orchestration** — Uses STS AssumeRole to operate across organization accounts
- **Multi-region orchestration** — Iterates over Control Tower governed regions
- **Idempotent operations** — Safe to re-run; handles existing resources gracefully

---

## Key Architectural Decisions

### 1. Delegated Admin Pattern
GuardDuty is managed via a delegated administrator account (typically the Security/Audit Account) rather than directly from the Management Account. This separates security operations from account management.

### 2. Centralized Findings Storage
All GuardDuty findings across all accounts and regions are published to a single S3 bucket in the Log Archive Account with KMS encryption and access logging.

### 3. Control Tower Region Discovery
Instead of hardcoding regions or enabling GuardDuty everywhere, the solution dynamically discovers Control Tower governed regions by inspecting CloudFormation StackSets.

### 4. Cross-Account Access via AWSControlTowerExecution
Uses the `AWSControlTowerExecution` role that is pre-provisioned in all Control Tower managed accounts, avoiding the need to create additional IAM roles.

### 5. Event-Driven New Account Enrollment
Leverages the Control Tower `CreateManagedAccount` lifecycle event to automatically enroll newly created accounts into GuardDuty.

---

## System Context

```
                    ┌──────────────────┐
                    │   AWS Control    │
                    │    Tower         │
                    │                  │
                    │ - Governed       │
                    │   Regions        │
                    │ - Account        │
                    │   Vending        │
                    └────────┬─────────┘
                             │ Lifecycle Events
                             ▼
┌──────────────────────────────────────────────┐
│            Management Account                │
│  ┌──────────────────────────────────────┐    │
│  │     Lambda-Enable-GuardDuty          │    │
│  │  ┌──────────┐  ┌─────────────────┐   │    │
│  │  │ CFN      │  │ EventBridge     │   │    │
│  │  │ Custom   │  │ Rule            │   │    │
│  │  │ Resource │  │ (CreateManaged  │   │    │
│  │  │          │  │  Account)       │   │    │
│  │  └────┬─────┘  └───────┬─────────┘   │    │
│  │       └────────┬───────┘             │    │
│  │                ▼                     │    │
│  │         lambda_handler()             │    │
│  └──────────────────────────────────────┘    │
└──────────────┬───────────────┬───────────────┘
               │               │
     STS AssumeRole    STS AssumeRole
               │               │
               ▼               ▼
┌──────────────────┐  ┌──────────────────┐
│ GuardDuty Master │  │  Log Archive     │
│ Account          │  │  Account         │
│ (Security/Audit) │  │                  │
│                  │  │ - S3 Bucket      │
│ - Delegated Admin│  │ - KMS Key        │
│ - GuardDuty Mgmt │  │ - Access Logging │
│ - Member Config  │  │                  │
└──────────────────┘  └──────────────────┘
        │
        │ GuardDuty
        │ Organization
        ▼
┌──────────────────┐
│ Member Accounts  │
│ (all ACTIVE)     │
│                  │
│ - GuardDuty      │
│   Detectors      │
│ - 6 Protection   │
│   Features       │
└──────────────────┘
```

---

## Related Documentation

- [Components](components.md)
- [Dependencies](dependencies.md)
- [Patterns](patterns.md)
- [Project Overview](../project-overview.md)
- [System Context Diagram](../diagrams/architecture/system-context.md)
