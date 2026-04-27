> ⚠️ **Early Access**: Behavior documentation is in early access. Please review critically.

# Error Handling — CfCT-Amazon-GuardDuty

> **Source:** [`lambda/index.py`](../../lambda/index.py)

---

## Error Handling Strategy Overview

The application uses a **graceful degradation** strategy with the following characteristics:
- All external API errors are caught as `botocore.exceptions.ClientError`
- CloudFormation paths signal success/failure via `cfnresponse.send()`
- Individual region/account failures do not halt the entire operation
- Specific error codes trigger idempotent behavior (e.g., `BucketAlreadyOwnedByYou`)

---

## 1. Top-Level CloudFormation Error Handling (`lambda_handler`)

### Create/Update Path (Lines 51–56)
```python
try:
    _enable_guardduty_workflow(...)
except ClientError as e:
    logger.exception("Failed during GuardDuty enablement")
    cfnresponse.send(event, context, cfnresponse.FAILED, e.response)
    return
```
**Behavior:** Any unhandled `ClientError` propagated from the enable workflow causes an immediate `FAILED` response to CloudFormation. The stack operation will fail.

### Delete Path (Lines 58–65)
```python
try:
    for region in control_tower_regions:
        if region in guardduty_regions:
            disable_guardduty_member(...)
    disable_guardduty_master()
except ClientError as e:
    logger.exception("Failed during GuardDuty disablement")
    cfnresponse.send(event, context, cfnresponse.FAILED, e.response)
    return
```
**Behavior:** Same pattern — unhandled errors cause `FAILED` response. Note that individual member disablement errors are caught internally, so only catastrophic failures reach this handler.

### Success Path (Line 68)
```python
cfnresponse.send(event, context, cfnresponse.SUCCESS, {})
```
**Behavior:** Only reached if no exception was thrown. Signals CloudFormation to mark the custom resource as successful.

### EventBridge Path (Lines 70–76)
**No cfnresponse signaling.** Uncaught exceptions are logged by the Lambda runtime to CloudWatch Logs and result in a Lambda execution failure.

---

## 2. Region-Level Error Handling (`enable_guardduty_master`)

### Detector Creation Error (Lines 345–347)
```python
except ClientError as e:
    skipregion = True
    logger.exception("Error enabling GuardDuty detector in region %s", region)
```
**Behavior:** Sets `skipregion = True`, which causes `_enable_guardduty_workflow` to skip member enrollment for this region. The error is logged but does NOT propagate.

### Admin Delegation Error (Lines 364–366)
```python
except ClientError as e:
    logger.exception("Error delegating GuardDuty admin in region %s", region)
    return True
```
**Behavior:** Returns `True` (skip region). The error is contained to the region level.

---

## 3. S3 Bucket Creation Error Handling (`create_s3_destination`)

### BucketAlreadyOwnedByYou (Lines 159–163)
```python
except ClientError as e:
    if e.response['Error']['Code'] == 'BucketAlreadyOwnedByYou':
        logger.info("Amazon S3 Bucket %s already exists.", bucket_name)
        if not kms_key_arn:
            kms_key_arn = create_kms_key(sts_session, bucket_region)
    else:
        raise
```
**Behavior:** Idempotent handling — treats existing bucket as success. If KMS key wasn't created yet, creates it now. Any other error is re-raised and propagates up.

---

## 4. KMS Key Error Handling (`create_kms_key`)

### NotFoundException (Lines 274–275)
```python
except kms_client.exceptions.NotFoundException:
    logger.info("Creating a new AWS KMS Key with the Alias %s", key_alias)
```
**Behavior:** `NotFoundException` is the expected path for key creation. This is not an error — it indicates the key doesn't exist yet and should be created.

---

## 5. Control Tower Region Discovery Fallback (`get_control_tower_regions`)

### StackSet Not Found (Lines 95–97)
```python
except ClientError as e:
    logger.warning("Control Tower StackSet not found: %s", e)
    control_tower_regions = {'us-east-1', 'eu-west-2'}
```
**Behavior:** Falls back to a hardcoded set of two regions. Logged as a warning. This is a **graceful degradation** pattern that allows the function to continue even without Control Tower StackSet data.

---

## 6. Publishing Destination Error Handling (`enable_guardduty_member`)

### Destination Configuration Error (Lines 405–406)
```python
except ClientError as e:
    logger.exception("Error configuring GuardDuty Publishing Destination in region %s", region)
```
**Behavior:** Logs the error but does NOT propagate. The function continues to configure features and enroll members even if the publishing destination fails.

---

## 7. Member Account Enrollment Error Handling (`enable_guardduty_member`)

### Member Creation + Feature Update (Lines 439–455)
```python
# Outer try/except
try:
    for batch in chunks(details, 50):
        unprocessed = create_members(...)['UnprocessedAccounts']
        if len(unprocessed) > 0:
            logger.warning("Unprocessed accounts during member creation: %s", unprocessed)
    for id_batch in chunks(all_account_ids, 50):
        try:
            s3_unprocessed = update_member_detectors(...)['UnprocessedAccounts']
            if len(s3_unprocessed) > 0:
                logger.warning("Unprocessed accounts during feature update: %s", s3_unprocessed)
        except ClientError as e:
            logger.exception("Error configuring features for accounts in region %s", region)
except ClientError as e:
    logger.exception("Error processing member accounts in region %s", region)
```
**Behavior:** Two levels of error handling:
- **Inner try/except**: Per-batch feature update errors are logged but don't stop other batches
- **Outer try/except**: Member creation errors are logged but don't propagate
- **Unprocessed accounts**: Logged as warnings, do not cause failure

---

## 8. Member Disablement Error Handling (`disable_guardduty_member`)

### Detector Listing Error (Lines 485–487)
```python
except ClientError as ex:
    logger.exception("Unable to list Amazon GuardDuty Detectors in region %s", region)
    return
```
**Behavior:** If unable to list detectors in the delegated admin account, the entire region's disablement is skipped via `return`.

### Per-Account Deletion Error (Lines 497–500)
```python
except ClientError as ex:
    logger.exception("Error disabling GuardDuty in Account ID: %s, region %s", account['Id'], region)
```
**Behavior:** Per-account errors are logged but do NOT halt processing of other accounts. The loop continues.

---

## 9. Delegated Admin Disablement Error Handling (`disable_guardduty_master`)

### Lines 472–473
```python
except ClientError as e:
    logger.exception("Error disabling GuardDuty delegated admin")
```
**Behavior:** Error is logged but does NOT propagate. This means the delete path may report success even if admin disablement failed.

---

## Error Handling Summary Matrix

| Function | Error Type | Behavior | Propagates? |
|---|---|---|---|
| `lambda_handler` (Create/Update) | `ClientError` | Send cfnresponse FAILED | ✗ (terminal) |
| `lambda_handler` (Delete) | `ClientError` | Send cfnresponse FAILED | ✗ (terminal) |
| `get_control_tower_regions` | `ClientError` | Fallback to hardcoded regions | ✗ |
| `create_s3_destination` | `BucketAlreadyOwnedByYou` | Reuse existing bucket | ✗ |
| `create_s3_destination` | Other `ClientError` | Re-raise | ✓ |
| `create_kms_key` | `NotFoundException` | Create new key (expected) | ✗ |
| `enable_guardduty_master` | `ClientError` (detector) | Skip region | ✗ |
| `enable_guardduty_master` | `ClientError` (admin) | Skip region | ✗ |
| `enable_guardduty_member` | `ClientError` (publishing) | Log and continue | ✗ |
| `enable_guardduty_member` | `ClientError` (members) | Log and continue | ✗ |
| `disable_guardduty_member` | `ClientError` (list) | Return (skip region) | ✗ |
| `disable_guardduty_member` | `ClientError` (per-account) | Log and continue | ✗ |
| `disable_guardduty_master` | `ClientError` | Log only | ✗ |

---

## Related Documentation

- [Business Logic](business-logic.md)
- [Decision Logic](decision-logic.md)
- [Workflows](workflows.md)
- [Error Handling Flow Diagram](../diagrams/behavioral/error-handling-flow.md)
