# CloudFormation Resource Diagram — CfCT-Amazon-GuardDuty

> See also: [Components](../../architecture/components.md)

```mermaid
graph TD
    subgraph "CloudFormation Resources"
        Role["LambdaRoleEnableGuardDuty<br/>AWS::IAM::Role<br/>DeletionPolicy: Retain"]
        Lambda["LambdaEnableGuardDuty<br/>AWS::Lambda::Function<br/>Python 3.12, 256MB, 600s"]
        Custom["CustomResourceEnableGuardDuty<br/>Custom::EnableGuardDuty"]
        LogGroup["LambdaLogGroup<br/>AWS::Logs::LogGroup<br/>Retention: 90 days"]
        EventRule["LifeCycleRuleGuardDuty<br/>AWS::Events::Rule<br/>CreateManagedAccount"]
        Permission["PermissionForCTEventToInvokeLambda<br/>AWS::Lambda::Permission"]
    end

    subgraph "Parameters"
        P1["OrganizationId"]
        P2["GuardDutyMasterAccountId"]
        P3["LogArchiveAccountId"]
        P4["S3SourceBucket"]
        P5["S3Key"]
        P6["RoleToAssume"]
    end

    Role -->|"!GetAtt Role.Arn"| Lambda
    Lambda -->|"!GetAtt Lambda.Arn"| Custom
    Lambda -->|"!GetAtt Lambda.Arn"| EventRule
    Lambda -->|"!GetAtt Lambda.Arn"| Permission
    EventRule -->|"!GetAtt Rule.Arn"| Permission

    P1 -->|"IAM Condition"| Role
    P2 -->|"Env Var"| Lambda
    P3 -->|"Env Var"| Lambda
    P4 -->|"S3 Code Source"| Lambda
    P5 -->|"S3 Code Source"| Lambda
    P6 -->|"Env Var + IAM"| Lambda

    style Role fill:#ffa,stroke:#333
    style Lambda fill:#adf,stroke:#333
    style Custom fill:#fda,stroke:#333
    style EventRule fill:#daf,stroke:#333
```
