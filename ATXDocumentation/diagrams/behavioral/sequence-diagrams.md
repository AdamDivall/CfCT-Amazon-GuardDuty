# Behavioral Diagrams

> **Related**: [Workflows](../../behavior/workflows.md) | [Decision Logic](../../behavior/decision-logic.md) | [Structural Diagrams](../structural/component-diagrams.md)

## 1. Sequence Diagram — Enable Flow

```mermaid
sequenceDiagram
    participant CFN as CloudFormation
    participant Lambda as Lambda Function
    participant STS as AWS STS
    participant Orgs as AWS Organizations
    participant CF as CloudFormation<br>(StackSets)
    participant S3 as Amazon S3<br>(Log Archive Acct)
    participant KMS as AWS KMS<br>(GD Master Acct)
    participant GD_Mgmt as GuardDuty<br>(Mgmt Acct)
    participant GD_Admin as GuardDuty<br>(GD Master Acct)

    CFN->>Lambda: Custom Resource Event (Create)
    Lambda->>CF: list_stack_instances(AWSControlTowerBP-BASELINE-CLOUDWATCH)
    CF-->>Lambda: Stack instances (regions)
    Lambda->>STS: assume_role(GD Master Account)
    STS-->>Lambda: Temporary credentials (session)
    Lambda->>Orgs: list_accounts() [paginated]
    Orgs-->>Lambda: Active accounts list

    Note over Lambda: Create S3 Destination
    Lambda->>STS: assume_role(Log Archive Account)
    STS-->>Lambda: Log Archive session
    Lambda->>KMS: describe_key(alias/ControlTowerGuardduty)
    alt Key not found
        Lambda->>KMS: create_key(policy)
        Lambda->>KMS: create_alias()
        Lambda->>KMS: enable_key_rotation()
    end
    Lambda->>S3: create_bucket(guardduty-{acct}-{region})
    Lambda->>S3: put_bucket_policy()
    Lambda->>S3: put_bucket_encryption()
    Lambda->>S3: put_bucket_versioning()
    Lambda->>S3: put_bucket_logging()

    loop For each CT Region
        Note over Lambda: Enable GuardDuty Master
        Lambda->>GD_Mgmt: list_detectors()
        alt No detector
            Lambda->>GD_Mgmt: create_detector(Enable=True)
        end
        Lambda->>GD_Mgmt: list_organization_admin_accounts()
        alt Admin not delegated
            Lambda->>GD_Mgmt: enable_organization_admin_account()
        end

        Note over Lambda: Enable GuardDuty Members
        Lambda->>GD_Admin: list_detectors()
        Lambda->>GD_Admin: list_publishing_destinations()
        alt No destinations
            Lambda->>GD_Admin: create_publishing_destination()
        else Destinations exist
            Lambda->>GD_Admin: update_publishing_destination()
        end
        Lambda->>GD_Admin: update_detector(S3+EKS)
        Lambda->>GD_Admin: update_organization_configuration()
        Lambda->>GD_Admin: create_members(batch of 50)
        Lambda->>GD_Admin: update_member_detectors(S3 protection)
    end

    Lambda->>CFN: cfnresponse.send(SUCCESS)
```

---

## 2. Sequence Diagram — Disable Flow

```mermaid
sequenceDiagram
    participant CFN as CloudFormation
    participant Lambda as Lambda Function
    participant STS as AWS STS
    participant GD_Mbr as GuardDuty<br>(Member Accounts)
    participant GD_Mgmt as GuardDuty<br>(Mgmt Acct)

    CFN->>Lambda: Custom Resource Event (Delete)
    Lambda->>Lambda: get_control_tower_regions()
    Lambda->>STS: assume_role(GD Master Account)
    Lambda->>Lambda: get_all_accounts()

    loop For each CT Region
        loop For each Member Account
            Lambda->>STS: assume_role(Member Account)
            Lambda->>GD_Mbr: list_detectors()
            Lambda->>GD_Mbr: delete_detector()
        end
    end

    Lambda->>GD_Mgmt: disable_organization_admin_account()
    Lambda->>CFN: cfnresponse.send(SUCCESS)
```

---

## 3. Sequence Diagram — New Account (EventBridge)

```mermaid
sequenceDiagram
    participant CT as Control Tower
    participant EB as EventBridge
    participant Lambda as Lambda Function

    CT->>EB: CreateManagedAccount event
    EB->>Lambda: Invoke (no RequestType)
    Note over Lambda: Same enable flow as<br>CloudFormation Create
    Lambda->>Lambda: Full enable workflow<br>(idempotent for existing accounts)
    Note over Lambda: No cfnresponse sent
```

---

## 4. Activity Diagram — lambda_handler Routing

```
                  ┌──────────────┐
                  │    START     │
                  └──────┬───────┘
                         │
                  ┌──────▼───────┐
                  │ Initialize:  │
                  │ - GD regions │
                  │ - CT regions │
                  │ - STS session│
                  │ - Accounts   │
                  └──────┬───────┘
                         │
                  ┌──────▼───────────┐
                  │ 'RequestType'    │
                  │  in event?       │
                  └──┬───────────┬───┘
                 YES │           │ NO
                     │           │
              ┌──────▼─────┐  ┌──▼────────────┐
              │ RequestType │  │ EventBridge    │
              │ == ?        │  │ Handler        │
              └──┬──────┬───┘  │ (Enable flow)  │
          Create/│      │Delete└───────────────┘
          Update │      │
                 │      │
          ┌──────▼──┐ ┌─▼──────────┐
          │ Enable  │ │ Disable    │
          │ Flow    │ │ Flow       │
          └────┬────┘ └─────┬──────┘
               │            │
          ┌────▼────────────▼─────┐
          │  cfnresponse.SUCCESS  │
          └───────────────────────┘
```

---

## 5. Data Flow Diagram — GuardDuty Findings

```
┌─────────────────────────────────────────────────────────────┐
│                    AWS Organization                          │
│                                                              │
│  ┌──────────┐    GuardDuty     ┌─────────────────────────┐  │
│  │ Member   │    Findings      │ GuardDuty Master Acct   │  │
│  │ Account  │ ──────────────▶  │ (Delegated Admin)       │  │
│  │ Detector │                  │                          │  │
│  └──────────┘                  │  ┌───────────────────┐  │  │
│                                │  │ Publishing Dest.  │  │  │
│  ┌──────────┐                  │  │ (S3 type)         │  │  │
│  │ Member   │ ──────────────▶  │  └────────┬──────────┘  │  │
│  │ Account  │                  └───────────┼─────────────┘  │
│  │ Detector │                              │                 │
│  └──────────┘                              │                 │
│                                            │                 │
│                          KMS Encryption    │                 │
│                          (CMK in GD Acct)  │                 │
│                                            ▼                 │
│                              ┌─────────────────────────┐    │
│                              │ Log Archive Account     │    │
│                              │                          │    │
│                              │  ┌───────────────────┐  │    │
│                              │  │ S3 Bucket          │  │    │
│                              │  │ guardduty-{acct}-  │  │    │
│                              │  │ {region}           │  │    │
│                              │  │                    │  │    │
│                              │  │ • SSE-KMS encrypt  │  │    │
│                              │  │ • HTTPS only       │  │    │
│                              │  │ • Versioning on    │  │    │
│                              │  │ • Access logging   │  │    │
│                              │  └───────────────────┘  │    │
│                              │                          │    │
│                              │  ┌───────────────────┐  │    │
│                              │  │ Access Logs Bucket │  │    │
│                              │  │ aws-controltower-  │  │    │
│                              │  │ s3-access-logs-... │  │    │
│                              │  └───────────────────┘  │    │
│                              └─────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘
```
