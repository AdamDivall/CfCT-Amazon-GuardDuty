# System Context Diagram — CfCT-Amazon-GuardDuty

> See also: [System Overview](../../architecture/system-overview.md)

```mermaid
graph TB
    subgraph "External Systems"
        CT["AWS Control Tower<br/>(Account Vending &<br/>Region Governance)"]
        CfCT["Customizations for<br/>Control Tower (CfCT)<br/>(Deployment Pipeline)"]
    end

    subgraph "Management Account"
        Stack["CloudFormation Stack<br/>├── Lambda Function<br/>├── IAM Role<br/>├── Custom Resource<br/>├── EventBridge Rule<br/>├── Lambda Permission<br/>└── CloudWatch Logs"]
    end

    subgraph "Security/Audit Account (GuardDuty Master)"
        GD_Central["GuardDuty<br/>Delegated Admin<br/>├── Detector (per region)<br/>├── Publishing Destination<br/>├── Features Config<br/>└── Organization Config"]
    end

    subgraph "Log Archive Account"
        S3_Central["S3 Bucket<br/>guardduty-{acct}-{region}<br/>├── KMS Encrypted<br/>├── Versioned<br/>├── Access Logged<br/>└── Bucket Policy"]
        KMS_Key["KMS Key<br/>alias/ControlTowerGuardduty<br/>├── Auto-Rotation<br/>└── Key Policy"]
    end

    subgraph "Member Accounts (N)"
        Member1["Account 1<br/>└── GuardDuty Detector"]
        Member2["Account 2<br/>└── GuardDuty Detector"]
        MemberN["Account N<br/>└── GuardDuty Detector"]
    end

    CfCT -->|"deploys"| Stack
    CT -->|"lifecycle events"| Stack
    CT -->|"region governance"| Stack

    Stack -->|"manages"| GD_Central
    Stack -->|"creates/configures"| S3_Central
    Stack -->|"creates/configures"| KMS_Key
    Stack -->|"enrolls"| Member1
    Stack -->|"enrolls"| Member2
    Stack -->|"enrolls"| MemberN

    GD_Central -->|"publishes findings"| S3_Central
    S3_Central -->|"encrypted by"| KMS_Key

    Member1 -.->|"findings flow"| GD_Central
    Member2 -.->|"findings flow"| GD_Central
    MemberN -.->|"findings flow"| GD_Central
```
