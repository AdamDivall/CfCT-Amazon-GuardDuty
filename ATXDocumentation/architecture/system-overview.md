# System Overview

> **Related**: [Components](./components.md) | [Dependencies](./dependencies.md) | [Patterns](./patterns.md) | [Technical Debt Report](../technical-debt-report.md)

## Purpose

The CfCT Amazon GuardDuty integration is a **serverless multi-account security automation solution** that automates the deployment and configuration of Amazon GuardDuty across all AWS accounts in an AWS Organization managed by AWS Control Tower. It uses Customizations for AWS Control Tower (CfCT) to deploy and manage the solution.

## Technology Stack

| Component | Technology | Version/Details |
|---|---|---|
| **Runtime** | Python | 3.9 (specified in CloudFormation) |
| **Compute** | AWS Lambda | 256 MB memory, 600s timeout, x86_64 |
| **Infrastructure** | AWS CloudFormation | Template version 2010-09-09 |
| **Event Source** | Amazon EventBridge | Control Tower lifecycle events |
| **SDK** | boto3 | AWS Lambda runtime-bundled (not pinned) |
| **Custom Resource** | cfnresponse | AWS-provided module |
| **Deployment** | CfCT (Customizations for Control Tower) | StackSet-based deployment |

## AWS Services Used

| Service | Purpose |
|---|---|
| **AWS Lambda** | Compute for orchestration logic |
| **Amazon GuardDuty** | Threat detection service being configured |
| **AWS STS** | Cross-account role assumption |
| **Amazon S3** | Storage for GuardDuty findings (publishing destination) |
| **AWS KMS** | Encryption of GuardDuty findings |
| **AWS Organizations** | Multi-account enumeration |
| **AWS CloudFormation** | Infrastructure provisioning and Custom Resource |
| **Amazon EventBridge** | Control Tower lifecycle event triggers |

## Deployment Model

### Account Topology

```
┌─────────────────────────────────────────────────┐
│           AWS Organization                       │
│                                                  │
│  ┌──────────────────┐   ┌─────────────────────┐ │
│  │ Management Acct   │   │ GuardDuty Master    │ │
│  │ (CT Home Region) │   │ (Delegated Admin)   │ │
│  │ - Lambda Function │──▶│ - GuardDuty Config  │ │
│  │ - EventBridge Rule│   │ - KMS Key           │ │
│  │ - IAM Role        │   └─────────────────────┘ │
│  └──────────────────┘                             │
│           │                                       │
│           ▼                                       │
│  ┌──────────────────┐   ┌─────────────────────┐ │
│  │ Log Archive Acct  │   │ Member Accounts     │ │
│  │ - S3 Bucket       │   │ - GuardDuty Detec.  │ │
│  │ - Access Logging   │   │ (Auto-configured)  │ │
│  └──────────────────┘   └─────────────────────┘ │
└─────────────────────────────────────────────────┘
```

### Deployment Flow
1. The CloudFormation template is deployed in the **Management Account** via CfCT StackSet
2. A Custom Resource triggers the Lambda function immediately upon deployment
3. Lambda assumes roles into the **GuardDuty Master Account** and **Log Archive Account**
4. GuardDuty is configured across all Control Tower governed regions
5. EventBridge rule auto-triggers for new accounts added via Control Tower

## Key Architectural Decisions

| Decision | Rationale |
|---|---|
| **Region filtering via CT StackSets** | GuardDuty is only enabled in Control Tower governed regions (not all regions) to reduce costs and align with governance boundaries |
| **Delegated Admin pattern** | Uses AWS Organizations delegated administrator for GuardDuty rather than managing from the management account |
| **Log Archive Account for S3** | Centralizes GuardDuty findings in the Control Tower Log Archive Account for compliance |
| **KMS encryption** | All GuardDuty findings are encrypted with a customer-managed KMS key in the GuardDuty Master Account |
| **EventBridge lifecycle events** | New accounts created via Control Tower Account Factory are automatically enrolled in GuardDuty |
| **AWSControlTowerExecution role** | Leverages the pre-existing Control Tower cross-account role for multi-account operations |

## Source File Structure

```
CfCT-Amazon-GuardDuty/
├── lambda/
│   └── index.py              # Main Lambda function (399 lines, 11 functions)
├── enable-guardduty.yaml     # CloudFormation template (157 lines, 5 resources)
├── enable-guardduty.json     # CloudFormation parameters (31 lines)
├── guardduty.zip             # Pre-packaged Lambda deployment artifact
├── diagrams/
│   ├── aws-guardduty.png     # Architecture diagram (image)
│   └── aws-guardduty.vsdx    # Architecture diagram (Visio source)
└── readme.md                 # Project documentation
```
