# Structural Diagrams

> **Related**: [Components](../../architecture/components.md) | [Program Structure](../../reference/program-structure.md) | [Behavioral Diagrams](../behavioral/sequence-diagrams.md)

## 1. Component Diagram — CloudFormation Resources

```mermaid
graph TD
    subgraph CloudFormation Stack
        CR[Custom::EnableGuardDuty<br>CustomResourceEnableGuardDuty]
        LF[AWS::Lambda::Function<br>LambdaEnableGuardDuty]
        IR[AWS::IAM::Role<br>LambdaRoleEnableGuardDuty]
        ER[AWS::Events::Rule<br>LifeCycleRuleGuardDuty]
        LP[AWS::Lambda::Permission<br>PermissionForCTEventToInvokeLambda]
    end

    IR -->|Role| LF
    LF -->|ServiceToken| CR
    LF -->|Target Arn| ER
    LF -->|FunctionName| LP
    ER -->|SourceArn| LP

    CR -.->|Triggers on Create/Update/Delete| LF
    ER -.->|Triggers on CreateManagedAccount| LF
```

### ASCII Representation
```
┌──────────────────────────────────────────────────────────┐
│                  CloudFormation Stack                      │
│                                                           │
│  ┌─────────────────────┐    ┌──────────────────────────┐ │
│  │  IAM Role           │───▶│  Lambda Function          │ │
│  │  (Execution Role)   │    │  Lambda-Enable-GuardDuty  │ │
│  └─────────────────────┘    └─────────┬──────┬─────────┘ │
│                                  ▲    │      │            │
│  ┌─────────────────────┐        │    │      │            │
│  │  Custom Resource    │────────┘    │      │            │
│  │  (Stack trigger)    │             │      │            │
│  └─────────────────────┘             │      │            │
│                                      │      │            │
│  ┌─────────────────────┐             │      │            │
│  │  EventBridge Rule   │─────────────┘      │            │
│  │  (Lifecycle event)  │                    │            │
│  └─────────────────────┘                    │            │
│                                             │            │
│  ┌─────────────────────┐                    │            │
│  │  Lambda Permission  │◀───────────────────┘            │
│  │  (EB → Lambda)      │                                 │
│  └─────────────────────┘                                 │
└──────────────────────────────────────────────────────────┘
```

---

## 2. Module Diagram — index.py Functions

```mermaid
graph TD
    LH[lambda_handler]
    GCR[get_control_tower_regions]
    AR[assume_role]
    GAA[get_all_accounts]
    CSD[create_s3_destination]
    CKK[create_kms_key]
    EGM[enable_guardduty_master]
    EGMb[enable_guardduty_member]
    DGM[disable_guardduty_master]
    DGMb[disable_guardduty_member]
    CH[chunks]

    LH --> GCR
    LH --> AR
    LH --> GAA
    LH --> CSD
    LH --> EGM
    LH --> EGMb
    LH --> DGM
    LH --> DGMb
    CSD --> AR
    CSD --> CKK
    EGMb --> CH
    DGMb --> AR
```

### ASCII Representation
```
                    lambda_handler
                    /    |    |    \
                   /     |    |     \
                  ▼      ▼    ▼      ▼
    get_control_  assume  get_all   create_s3_
    tower_regions  _role  _accounts  destination
                   ▲  ▲              /       \
                   │  │             ▼         ▼
                   │  │        assume_role  create_kms_key
                   │  │
    lambda_handler calls:
                   │  │
                   ▼  ▼
    enable_guardduty  enable_guardduty  disable_guardduty  disable_guardduty
    _master           _member           _master            _member
                        │                                    │
                        ▼                                    ▼
                      chunks                            assume_role
```

---

## 3. Package Dependency Graph

```mermaid
graph LR
    subgraph Python Packages
        B[boto3]
        BC[botocore]
        CFN[cfnresponse]
        J[json stdlib]
        O[os stdlib]
    end

    subgraph Application
        IP[index.py]
    end

    IP --> B
    IP --> BC
    IP --> CFN
    IP --> J
    IP --> O
    B --> BC
```

### ASCII Representation
```
                   index.py
                  /  |  |  \  \
                 ▼   ▼  ▼   ▼  ▼
              boto3 json os cfnresponse botocore.exceptions
                |                          ▲
                └──────────────────────────┘
                     (boto3 depends on botocore)
```
