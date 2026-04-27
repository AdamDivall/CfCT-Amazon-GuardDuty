# Function Dependency Graph — CfCT-Amazon-GuardDuty

> See also: [Program Structure](../../reference/program-structure.md)

```mermaid
graph TD
    LH["lambda_handler()<br/>Line 43"]
    EWF["_enable_guardduty_workflow()<br/>Line 25"]
    GP["get_partition()<br/>Line 19"]
    CTR["get_control_tower_regions()<br/>Line 86"]
    AR["assume_role()<br/>Line 103"]
    GAA["get_all_accounts()<br/>Line 121"]
    CS3["create_s3_destination()<br/>Line 134"]
    CKK["create_kms_key()<br/>Line 262"]
    EGM["enable_guardduty_master()<br/>Line 327"]
    EGMem["enable_guardduty_member()<br/>Line 376"]
    CH["chunks()<br/>Line 458"]
    DGM["disable_guardduty_master()<br/>Line 463"]
    DGMem["disable_guardduty_member()<br/>Line 477"]

    LH -->|"all paths"| CTR
    LH -->|"all paths"| AR
    LH -->|"all paths"| GAA
    LH -->|"Create/Update/EB"| EWF
    LH -->|"Delete"| DGMem
    LH -->|"Delete"| DGM

    EWF --> CS3
    EWF --> EGM
    EWF --> EGMem

    CS3 --> GP
    CS3 --> AR
    CS3 --> CKK

    CKK --> GP
    AR --> GP

    EGMem --> CH
    DGMem --> AR

    style LH fill:#f96,stroke:#333
    style EWF fill:#ff9,stroke:#333
    style CS3 fill:#9cf,stroke:#333
    style EGMem fill:#9cf,stroke:#333
```
