# Enable Workflow Sequence Diagram — CfCT-Amazon-GuardDuty

> See also: [Workflows](../../behavior/workflows.md)

```mermaid
sequenceDiagram
    participant CFN as CloudFormation
    participant LH as lambda_handler
    participant CT as Control Tower<br/>(CloudFormation API)
    participant Orgs as Organizations
    participant STS as STS
    participant S3 as S3 (Log Archive)
    participant KMS as KMS (GD Master)
    participant GD_Mgmt as GuardDuty<br/>(Mgmt Account)
    participant GD_Admin as GuardDuty<br/>(Delegated Admin)

    CFN->>LH: RequestType: Create/Update
    LH->>CT: get_control_tower_regions()
    CT-->>LH: [region1, region2, ...]
    LH->>STS: assume_role(master_account)
    STS-->>LH: boto3.Session
    LH->>Orgs: get_all_accounts()
    Orgs-->>LH: [active accounts]

    Note over LH: _enable_guardduty_workflow()

    LH->>STS: assume_role(log_archive_account)
    STS-->>LH: log_archive_session
    LH->>KMS: create_kms_key()
    KMS-->>LH: kms_key_arn
    LH->>S3: create_bucket()
    S3-->>LH: bucket created
    LH->>S3: put_bucket_policy()
    LH->>S3: put_bucket_encryption()
    LH->>S3: put_bucket_versioning()
    LH->>S3: put_bucket_logging()

    loop For each CT region
        LH->>GD_Mgmt: enable_guardduty_master(region)
        GD_Mgmt-->>LH: detector created, admin delegated

        LH->>GD_Admin: configure publishing destination
        LH->>GD_Admin: update_detector(features)
        LH->>GD_Admin: update_organization_configuration()

        loop For each batch of 50 accounts
            LH->>GD_Admin: create_members(batch)
            LH->>GD_Admin: update_member_detectors(batch)
        end
    end

    LH->>CFN: cfnresponse.SUCCESS
```
