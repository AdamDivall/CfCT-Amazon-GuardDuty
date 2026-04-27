# Cross-Account Access Patterns — CfCT-Amazon-GuardDuty

> See also: [Security Patterns](../../analysis/security-patterns.md)

```mermaid
sequenceDiagram
    participant Lambda as Lambda Function<br/>(Management Account)
    participant STS as AWS STS
    participant GD_Master as GuardDuty Master<br/>Account
    participant Log_Archive as Log Archive<br/>Account
    participant Member as Member Account (N)

    Note over Lambda: Lambda runs with<br/>LambdaRoleEnableGuardDuty

    rect rgb(200, 230, 255)
        Note over Lambda,GD_Master: Session 1: GuardDuty Master Account
        Lambda->>STS: AssumeRole(arn:aws:iam::{GD_Master}:role/AWSControlTowerExecution)
        Note over STS: Validates:<br/>1. aws:PrincipalOrgId condition<br/>2. Role trust policy
        STS-->>Lambda: Temporary Credentials (1hr)
        Lambda->>GD_Master: GuardDuty API calls (delegated admin session)
        Lambda->>GD_Master: KMS API calls (create/describe key)
    end

    rect rgb(200, 255, 200)
        Note over Lambda,Log_Archive: Session 2: Log Archive Account
        Lambda->>STS: AssumeRole(arn:aws:iam::{Log_Archive}:role/AWSControlTowerExecution)
        STS-->>Lambda: Temporary Credentials (1hr)
        Lambda->>Log_Archive: S3 API calls (create bucket, set policy)
        Lambda->>Log_Archive: STS GetCallerIdentity (get account ID)
    end

    rect rgb(255, 230, 200)
        Note over Lambda,Member: Session 3: Member Accounts (disable only)
        loop For each member account
            Lambda->>STS: AssumeRole(arn:aws:iam::{Member}:role/AWSControlTowerExecution)
            STS-->>Lambda: Temporary Credentials (1hr)
            Lambda->>Member: GuardDuty: list_detectors, delete_detector
        end
    end
```

## Access Pattern Summary

| Session | Target Account | Role Assumed | Operations | When Used |
|---|---|---|---|---|
| 1 | GuardDuty Master | `AWSControlTowerExecution` | GuardDuty management, KMS key management | Enable + Disable |
| 2 | Log Archive | `AWSControlTowerExecution` | S3 bucket creation and configuration | Enable only |
| 3 | Each Member | `AWSControlTowerExecution` | GuardDuty detector deletion | Disable only |

## Security Controls

```
┌─────────────────────────────────────────────────┐
│ IAM Policy (Management Account)                  │
│                                                  │
│ sts:AssumeRole                                   │
│ Resource: arn:aws:iam::*:role/{RoleToAssume}     │
│ Condition:                                       │
│   StringEquals:                                  │
│     aws:PrincipalOrgId: {OrganizationId}         │
│                                                  │
│ ► Cannot assume roles outside the organization   │
│ ► Cannot assume roles other than {RoleToAssume}  │
│ ► All sessions named 'EnableGuardDuty' for audit │
└─────────────────────────────────────────────────┘
```
