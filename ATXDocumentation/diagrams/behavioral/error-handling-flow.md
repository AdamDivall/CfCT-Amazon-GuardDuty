# Error Handling Flow — CfCT-Amazon-GuardDuty

> See also: [Error Handling](../../behavior/error-handling.md)

```mermaid
flowchart TD
    Start["Lambda Invoked"]
    HasRT{"'RequestType'<br/>in event?"}
    IsCreateUpdate{"RequestType =<br/>Create/Update?"}
    IsDelete{"RequestType =<br/>Delete?"}

    EnableWF["_enable_guardduty_workflow()"]
    DisableWF["disable workflow"]
    EventBridgeWF["_enable_guardduty_workflow()<br/>(EventBridge path)"]

    EnableErr{"ClientError?"}
    DisableErr{"ClientError?"}

    SendSuccess["cfnresponse.send(SUCCESS)"]
    SendFailed["cfnresponse.send(FAILED)"]
    LogException["logger.exception()"]
    LambdaEnd["Lambda execution ends"]

    Start --> HasRT
    HasRT -->|Yes| IsCreateUpdate
    HasRT -->|No| EventBridgeWF

    IsCreateUpdate -->|Yes| EnableWF
    IsCreateUpdate -->|No| IsDelete

    IsDelete -->|Yes| DisableWF

    EnableWF --> EnableErr
    EnableErr -->|Yes| SendFailed
    EnableErr -->|No| SendSuccess

    DisableWF --> DisableErr
    DisableErr -->|Yes| SendFailed
    DisableErr -->|No| SendSuccess

    SendSuccess --> LambdaEnd
    SendFailed --> LogException --> LambdaEnd

    EventBridgeWF --> LambdaEnd

    subgraph "Region-Level Error Handling"
        RegionOp["enable_guardduty_master()"]
        RegionErr{"ClientError?"}
        SkipRegion["skipregion = True<br/>Continue to next region"]
        ContinueRegion["Process member accounts"]

        RegionOp --> RegionErr
        RegionErr -->|Yes| SkipRegion
        RegionErr -->|No| ContinueRegion
    end

    subgraph "Account-Level Error Handling"
        AccountOp["Per-account operations"]
        AccountErr{"ClientError?"}
        LogWarn["logger.warning()<br/>Continue to next account"]
        AccountDone["Account processed"]

        AccountOp --> AccountErr
        AccountErr -->|Yes| LogWarn
        AccountErr -->|No| AccountDone
    end

    subgraph "Idempotent Error Handling"
        S3Create["S3 create_bucket()"]
        S3Err{"BucketAlready<br/>OwnedByYou?"}
        ReuseExisting["Reuse existing bucket"]
        OtherError["Re-raise exception"]

        S3Create --> S3Err
        S3Err -->|Yes| ReuseExisting
        S3Err -->|No| OtherError
    end
```
