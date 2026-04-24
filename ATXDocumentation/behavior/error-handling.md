> ⚠️ **Early Access**: Behavior documentation is in early access. Please review critically.

# Error Handling

> **Related**: [Business Logic](./business-logic.md) | [Decision Logic](./decision-logic.md) | [Security Patterns](../analysis/security-patterns.md) | [Technical Debt Report](../technical-debt-report.md)

This document catalogs all exception handling patterns in `lambda/index.py`.

---

## Exception Handling Inventory

### Pattern Summary

| # | Function | Exception Type | Behavior | Category |
|---|---|---|---|---|
| 1 | `lambda_handler` (Create/Update) | `ClientError` | Print error, send cfnresponse.FAILED | Error reporting |
| 2 | `lambda_handler` (Delete) | `ClientError` | Print error, send cfnresponse.FAILED | Error reporting |
| 3 | `get_control_tower_regions` | `Exception` | Fallback to hardcoded regions | Silent fallback |
| 4 | `create_s3_destination` | `Exception` | Print "already exists", continue | Silent continuation |
| 5 | `create_kms_key` | `Exception` | Create new key | Expected flow |
| 6 | `enable_guardduty_master` (detector) | `Exception` | Set skipregion=True | Region skipping |
| 7 | `enable_guardduty_master` (admin) | `Exception` | Print error | Silent error |
| 8 | `enable_guardduty_member` (list detectors) | `Exception` | Print error, return early | Early return |
| 9 | `enable_guardduty_member` (pub dest) | `Exception` | Print error | Silent error |
| 10 | `enable_guardduty_member` (S3 protection) | `ClientError` | Print error with account/region | Error logging |
| 11 | `enable_guardduty_member` (members) | `ClientError` | Print error with account | Error logging |
| 12 | `disable_guardduty_master` | `Exception` | Print error | Silent error |
| 13 | `disable_guardduty_member` (list detectors) | `Exception` | Print error, return early | Early return |

---

## Detailed Exception Handling Analysis

### 1. CloudFormation Handler — Enable Path

**Location**: `lambda_handler()`, lines ~31-52
```python
try:
    # ... enable flow ...
except ClientError as e:
    print(e.response['Error']['Message'])
    cfnresponse.send(event, context, cfnresponse.FAILED, e.response)
```
- **Scope**: Wraps entire Create/Update flow
- **Exception Type**: `ClientError` only — unhandled `Exception` types will propagate
- **Behavior**: Sends FAILED response to CloudFormation with error details
- **cfnresponse.SUCCESS** is sent AFTER the try/except block, meaning it's sent even if the except doesn't catch (for non-ClientError exceptions, cfnresponse.SUCCESS may still be sent — this is a bug potential)

### 2. CloudFormation Handler — Disable Path

**Location**: `lambda_handler()`, lines ~56-69
```python
try:
    # ... disable flow ...
except ClientError as e:
    print(e.response['Error']['Message'])
    cfnresponse.send(event, context, cfnresponse.FAILED, e.response)
```
- **Identical pattern** to the enable path
- Same concern about non-ClientError exceptions

### 3. Control Tower Region Discovery Fallback

**Location**: `get_control_tower_regions()`, lines ~100-106
```python
try:
    stack_instances = cloudformation_client.list_stack_instances(
        StackSetName="AWSControlTowerBP-BASELINE-CLOUDWATCH"
    )
    # ... extract regions ...
except Exception as e:
    print(f"Control Tower StackSet not found in this region")
    control_tower_regions = {'us-east-1', 'eu-west-2'}
```
- **Exception Type**: Broad `Exception` catch
- **Behavior**: Silent fallback to hardcoded regions
- **Concern**: ANY error (permissions, network, throttle) results in wrong regions
- **Log Message**: Misleading — says "not found" even for permissions/network errors

### 4. S3 Bucket Creation — Already Exists

**Location**: `create_s3_destination()`, lines ~187-189
```python
try:
    if bucket_region in allowed_regions:
        # ... create_bucket ...
    elif bucket_region.startswith('eu'):
        # ... create_bucket ...
    else:
        # ... create_bucket ...
except Exception as e:
    print(f"Amazon S3 Bucket {bucket_name} already exists.")
```
- **Exception Type**: Broad `Exception` catch
- **Behavior**: Assumes ANY error means bucket exists; continues with policy/encryption setup
- **Concern**: Permission errors, invalid bucket names, or service errors are all silently treated as "already exists"
- **Post-catch**: Bucket policy, encryption, versioning, and logging are applied OUTSIDE the try block, so they execute regardless

### 5. KMS Key — Idempotency Check

**Location**: `create_kms_key()`, lines ~270-275
```python
try:
    key_response = kms_client.describe_key(KeyId=key_alias)
    print(f"Found an existing AWS KMS Key with the Alias: {key_alias}.")
    return key_response['KeyMetadata']['Arn']
except Exception as e:
    print(f"Creating a new AWS KMS Key with the Alias {key_alias}.")
    # ... create key ...
```
- **Exception Type**: Broad `Exception` catch
- **Behavior**: Exception = key not found → create new key
- **Concern**: Permission errors during describe_key lead to duplicate key creation attempts

### 6. GuardDuty Master — Detector Operations

**Location**: `enable_guardduty_master()`, lines ~330-340
```python
try:
    detectors = guardduty_client.list_detectors()
    # ... check and create detector ...
except Exception as e:
    skipregion = True
    print(e)
```
- **Exception Type**: Broad `Exception` catch
- **Behavior**: Sets `skipregion=True` causing entire region to be skipped
- **Impact**: Permission errors or transient failures skip the region entirely

### 7. GuardDuty Master — Admin Delegation

**Location**: `enable_guardduty_master()`, lines ~341-353
```python
try:
    if skipregion:
        return skipregion
    elif delegated_admin['AdminAccounts']...:
        # ... already configured ...
    else:
        # ... delegate admin ...
    return skipregion
except Exception as e:
    print(e)
```
- **Exception Type**: Broad `Exception` catch
- **Behavior**: Prints error, no return value (returns `None` implicitly)
- **Concern**: Caller checks `if skipregion:` which evaluates `None` as falsy — proceeds as if region is OK

### 8. GuardDuty Member — Detector List

**Location**: `enable_guardduty_member()`, lines ~360-365
```python
try:
    detector_ids = delegated_admin_client.list_detectors()
except Exception as ex:
    print(f"Unable to list Amazon GuardDuty Detectors in region {region}. Error: {ex}")
    return
```
- **Behavior**: Returns early, skipping member configuration for this region
- **Better pattern**: Includes region context in error message

### 9. GuardDuty Member — Publishing Destination

**Location**: `enable_guardduty_member()`, lines ~370-385
```python
try:
    if not publishing_destinations['Destinations']:
        # ... create publishing destination ...
    else:
        # ... update publishing destination ...
except Exception as e:
    print(f"Error Creating or Updating the Amazon GuardDuty Publishing Destination: {e}")
```
- **Behavior**: Logs error but continues execution (detector update and member creation still proceed)

### 10-11. GuardDuty Member — Account Processing

**Location**: `enable_guardduty_member()`, lines ~400-420
```python
try:
    for b in details_batch:
        unprocessed_accounts = delegated_admin_client.create_members(...)
        # ...
    try:
        for i in ids_batch:
            s3_unprocessed_accounts = delegated_admin_client.update_member_detectors(...)
            # ...
    except ClientError as s3_exception:
        print(f"Error configuring Amazon S3 Protection ... Account ID: {account}, Region: {region}...")
except ClientError as e:
    print(f"Error Processing Account ID {account}. Error: {e}")
```
- **Nested try/except**: Inner ClientError for S3 protection, outer ClientError for member creation
- **Variable Scope Issue**: `account` in error messages references the last value from the `for account in accounts` loop, not necessarily the failed account
- **Behavior**: Errors are logged but don't stop processing of remaining accounts

---

## cfnresponse Integration

### Response Flow
```
CloudFormation Event
  └── lambda_handler
      ├── TRY enable/disable flow
      │   ├── SUCCESS → falls through to cfnresponse.send(SUCCESS)
      │   └── ClientError → cfnresponse.send(FAILED)
      └── cfnresponse.send(SUCCESS)  ← ALWAYS executed after try/except
```

**Key Concern**: The `cfnresponse.send(event, context, cfnresponse.SUCCESS, {})` call is OUTSIDE the try/except blocks. This means:
- For `ClientError`: Both FAILED and SUCCESS responses may be sent
- For non-`ClientError` exceptions: Only SUCCESS might be sent (if exception doesn't prevent reaching this line)
- For EventBridge events: cfnresponse is never called (no `RequestType` in event)

---

## Error Handling Patterns Summary

| Pattern | Count | Quality |
|---|---|---|
| Broad `Exception` catch | 7 | ⚠️ Too broad — masks real errors |
| Specific `ClientError` catch | 4 | ✅ Appropriate for AWS API errors |
| Silent fallback | 2 | ⚠️ Hides failures |
| Early return on error | 2 | ✅ Prevents cascading failures |
| Error logging only | 5 | ⚠️ No recovery action |
| cfnresponse on error | 2 | ✅ Proper CloudFormation integration |
