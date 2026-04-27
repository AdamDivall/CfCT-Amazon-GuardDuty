# Disable Workflow Sequence Diagram — CfCT-Amazon-GuardDuty

> See also: [Workflows](../../behavior/workflows.md)

```mermaid
sequenceDiagram
    participant CFN as CloudFormation
    participant LH as lambda_handler
    participant CT as Control Tower
    participant Orgs as Organizations
    participant STS as STS
    participant GD_Admin as GuardDuty<br/>(Delegated Admin)
    participant GD_Member as GuardDuty<br/>(Member Accounts)
    participant GD_Mgmt as GuardDuty<br/>(Mgmt Account)

    CFN->>LH: RequestType: Delete
    LH->>CT: get_control_tower_regions()
    CT-->>LH: [region1, region2, ...]
    LH->>STS: assume_role(master_account)
    STS-->>LH: admin_session
    LH->>Orgs: get_all_accounts()
    Orgs-->>LH: [active accounts]

    loop For each CT region (if GD-supported)
        Note over LH: disable_guardduty_member()
        LH->>GD_Admin: list_detectors(region)

        loop For each account
            LH->>STS: assume_role(account)
            STS-->>LH: member_session
            LH->>GD_Member: list_detectors()
            GD_Member-->>LH: detector_ids
            LH->>GD_Member: delete_detector(id)
            Note over GD_Member: GuardDuty disabled
        end
    end

    Note over LH: disable_guardduty_master()
    LH->>GD_Mgmt: disable_organization_admin_account()
    Note over GD_Mgmt: Delegated admin removed

    Note over LH: S3 bucket intentionally NOT deleted

    LH->>CFN: cfnresponse.SUCCESS
```
