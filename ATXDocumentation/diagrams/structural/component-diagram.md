# Component Diagram — CfCT-Amazon-GuardDuty

> See also: [Components](../../architecture/components.md)

```mermaid
graph TB
    subgraph "Management Account"
        CFN["CloudFormation Stack"]
        CR["Custom Resource<br/>Custom::EnableGuardDuty"]
        Lambda["Lambda Function<br/>Lambda-Enable-GuardDuty<br/>(Python 3.12)"]
        IAM["IAM Role<br/>LambdaRoleEnableGuardDuty"]
        EB["EventBridge Rule<br/>LifeCycleRuleGuardDuty"]
        CW["CloudWatch Logs<br/>/aws/lambda/Lambda-Enable-GuardDuty"]
        Perm["Lambda Permission"]
    end

    subgraph "GuardDuty Master Account"
        GD_Admin["GuardDuty<br/>Delegated Admin"]
        KMS["KMS Key<br/>alias/ControlTowerGuardduty"]
    end

    subgraph "Log Archive Account"
        S3["S3 Bucket<br/>guardduty-{acct}-{region}"]
    end

    subgraph "Member Accounts (N)"
        GD_Member["GuardDuty<br/>Detectors"]
    end

    subgraph "AWS Services"
        STS["AWS STS"]
        Orgs["AWS Organizations"]
        CT["AWS Control Tower"]
    end

    CFN --> CR
    CR -->|"triggers"| Lambda
    EB -->|"triggers"| Lambda
    Perm -->|"allows"| EB
    Lambda -->|"uses"| IAM
    Lambda -->|"logs"| CW
    Lambda -->|"assume role"| STS
    Lambda -->|"list accounts"| Orgs
    Lambda -->|"list regions"| CT
    STS -->|"access"| GD_Admin
    STS -->|"access"| S3
    STS -->|"access"| GD_Member
    GD_Admin -->|"publishes to"| S3
    S3 -->|"encrypted by"| KMS
```
