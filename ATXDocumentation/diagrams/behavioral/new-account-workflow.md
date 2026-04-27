# New Account Enrollment Workflow — CfCT-Amazon-GuardDuty

> See also: [Workflows](../../behavior/workflows.md)

```mermaid
sequenceDiagram
    participant CT as Control Tower
    participant EB as EventBridge Rule
    participant LH as lambda_handler
    participant STS as STS
    participant Orgs as Organizations
    participant S3 as S3 (Log Archive)
    participant KMS as KMS
    participant GD as GuardDuty<br/>(Delegated Admin)

    CT->>EB: CreateManagedAccount event
    EB->>LH: Invoke (no RequestType)

    Note over LH: EventBridge path<br/>(no cfnresponse)

    LH->>LH: get_control_tower_regions()
    LH->>STS: assume_role(master_account)
    LH->>Orgs: get_all_accounts()
    Note over Orgs: Includes new account

    Note over LH: _enable_guardduty_workflow()
    Note over LH: Idempotent operations:

    LH->>S3: create_bucket()
    Note over S3: BucketAlreadyOwnedByYou<br/>→ reuse existing

    LH->>KMS: describe_key(alias)
    Note over KMS: Key exists → reuse

    loop For each CT region
        LH->>GD: enable_guardduty_master(region)
        Note over GD: Detector exists → skip<br/>Admin delegated → skip

        LH->>GD: create_members([...new account...])
        LH->>GD: update_member_detectors()
        Note over GD: New account enrolled
    end

    Note over LH: Execution complete<br/>(no cfnresponse sent)
```
