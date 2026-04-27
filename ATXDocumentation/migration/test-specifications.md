# Test Specifications — CfCT-Amazon-GuardDuty

> **Source:** [`lambda/index.py`](../../lambda/index.py)

---

## Unit Test Cases

### TC-01: `get_partition()`
| Test | Input | Expected Output | Mock Required |
|---|---|---|---|
| TC-01a: Standard partition | STS returns `arn:aws:sts::123456789012:...` | `"aws"` | `sts.get_caller_identity` |
| TC-01b: GovCloud partition | STS returns `arn:aws-us-gov:sts::...` | `"aws-us-gov"` | `sts.get_caller_identity` |
| TC-01c: China partition | STS returns `arn:aws-cn:sts::...` | `"aws-cn"` | `sts.get_caller_identity` |

### TC-02: `get_control_tower_regions()`
| Test | Input | Expected Output | Mock Required |
|---|---|---|---|
| TC-02a: Normal operation | StackSet exists with 3 regions | `['us-east-1', 'eu-west-1', 'ap-southeast-1']` | `cloudformation.list_stack_instances` |
| TC-02b: StackSet not found | ClientError raised | `['us-east-1', 'eu-west-2']` (fallback) | `cloudformation.list_stack_instances` |
| TC-02c: Multiple pages | 2 pages of results | All regions from both pages | Paginator mock |

### TC-03: `assume_role()`
| Test | Input | Expected Output | Mock Required |
|---|---|---|---|
| TC-03a: Successful assumption | Valid account ID, role name | `boto3.Session` with temp credentials | `sts.assume_role` |
| TC-03b: Role not found | Invalid role | `ClientError` raised | `sts.assume_role` |
| TC-03c: Access denied | No trust relationship | `ClientError` raised | `sts.assume_role` |

### TC-04: `get_all_accounts()`
| Test | Input | Expected Output | Mock Required |
|---|---|---|---|
| TC-04a: Mixed accounts | 3 ACTIVE, 1 SUSPENDED | List of 3 accounts | `organizations.list_accounts` |
| TC-04b: Empty org | No accounts | Empty list | `organizations.list_accounts` |
| TC-04c: All suspended | 2 SUSPENDED accounts | Empty list | `organizations.list_accounts` |
| TC-04d: Pagination | 200 accounts (2 pages) | All 200 accounts | Paginator mock |

### TC-05: `create_kms_key()`
| Test | Input | Expected Output | Mock Required |
|---|---|---|---|
| TC-05a: Key exists | Alias found | Existing key ARN | `kms.describe_key` |
| TC-05b: Key doesn't exist | NotFoundException | New key ARN | `kms.describe_key`, `kms.create_key`, `kms.create_alias`, `kms.enable_key_rotation` |
| TC-05c: Key rotation enabled | New key created | `enable_key_rotation` called | `kms` client |

### TC-06: `create_s3_destination()`
| Test | Input | Expected Output | Mock Required |
|---|---|---|---|
| TC-06a: New bucket (us-east-1) | Region = us-east-1 | `{DestinationArn, KmsKeyArn}` | S3, KMS, STS |
| TC-06b: New bucket (other region) | Region = eu-west-1 | `{DestinationArn, KmsKeyArn}` with LocationConstraint | S3, KMS, STS |
| TC-06c: Bucket already exists | BucketAlreadyOwnedByYou | `{DestinationArn, KmsKeyArn}` (reused) | S3, KMS, STS |
| TC-06d: Bucket error (other) | Other ClientError | Exception raised | S3 |
| TC-06e: Bucket policy applied | Successful creation | `put_bucket_policy` called with 5 statements | S3 |
| TC-06f: Versioning enabled | Successful creation | `put_bucket_versioning` called | S3 |
| TC-06g: Access logging enabled | Successful creation | `put_bucket_logging` called | S3 |

### TC-07: `enable_guardduty_master()`
| Test | Input | Expected Output | Mock Required |
|---|---|---|---|
| TC-07a: No detector, no admin | Empty lists | `False` (detector created, admin delegated) | GuardDuty |
| TC-07b: Detector exists, admin correct | Pre-existing | `False` (skipped) | GuardDuty |
| TC-07c: Detector error | ClientError on create | `True` (skip region) | GuardDuty |
| TC-07d: Admin delegation error | ClientError on delegate | `True` (skip region) | GuardDuty |

### TC-08: `enable_guardduty_member()`
| Test | Input | Expected Output | Mock Required |
|---|---|---|---|
| TC-08a: No existing destination | Empty destinations | Publishing destination created | GuardDuty |
| TC-08b: Existing destination | Destination exists | Publishing destination updated | GuardDuty |
| TC-08c: Features configured | Detector exists | `update_detector` called with 6 features | GuardDuty |
| TC-08d: Org config updated | Detector exists | `update_organization_configuration` called | GuardDuty |
| TC-08e: Batch enrollment | 120 accounts | 3 batches of 50, 50, 20 | GuardDuty |
| TC-08f: Unprocessed accounts | Partial failure | Warning logged, no exception | GuardDuty |
| TC-08g: Master excluded | Master in accounts list | Master not enrolled as member | GuardDuty |

### TC-09: `chunks()`
| Test | Input | Expected Output | Mock Required |
|---|---|---|---|
| TC-09a: Exact division | `[1,2,3,4], 2` | `[[1,2], [3,4]]` | None |
| TC-09b: Remainder | `[1,2,3], 2` | `[[1,2], [3]]` | None |
| TC-09c: Empty list | `[], 50` | `[]` (no chunks) | None |
| TC-09d: Single item | `[1], 50` | `[[1]]` | None |

### TC-10: `disable_guardduty_master()`
| Test | Input | Expected Output | Mock Required |
|---|---|---|---|
| TC-10a: Success | Admin exists | Admin disabled, logged | GuardDuty |
| TC-10b: Error | ClientError | Error logged, no exception | GuardDuty |

### TC-11: `disable_guardduty_member()`
| Test | Input | Expected Output | Mock Required |
|---|---|---|---|
| TC-11a: Members with detectors | Detectors found | Detectors deleted | GuardDuty, STS |
| TC-11b: Member without detector | Empty detectors | No action taken | GuardDuty, STS |
| TC-11c: List detectors fails | ClientError | Function returns early | GuardDuty |
| TC-11d: Per-account error | One account fails | Other accounts still processed | GuardDuty, STS |

---

## Integration Test Scenarios

### IT-01: Full Enable Workflow
**Scenario:** CloudFormation Create event → complete enablement
**Validate:** S3 bucket created, KMS key created, detectors created, members enrolled, cfnresponse SUCCESS

### IT-02: Full Disable Workflow
**Scenario:** CloudFormation Delete event → complete disablement
**Validate:** Member detectors deleted, admin disabled, S3 bucket retained, cfnresponse SUCCESS

### IT-03: EventBridge New Account
**Scenario:** CreateManagedAccount event → new account enrolled
**Validate:** Existing resources reused, new account enrolled in all regions

### IT-04: Idempotent Re-run
**Scenario:** Enable workflow run twice
**Validate:** Second run completes successfully without creating duplicate resources

---

## Edge Cases

| # | Edge Case | Expected Behavior |
|---|---|---|
| E-01 | Empty accounts list | Workflow completes, no member operations |
| E-02 | No Control Tower regions (fallback) | Uses `{'us-east-1', 'eu-west-2'}` |
| E-03 | Region not supported by GuardDuty | Region silently skipped |
| E-04 | Lambda timeout (600s) | CloudFormation receives no response, eventually fails |
| E-05 | All regions fail `enable_guardduty_master` | No member enrollment attempted, cfnresponse SUCCESS still sent |

---

## Related Documentation

- [Component Order](component-order.md)
- [Validation Criteria](validation-criteria.md)
- [Error Handling](../behavior/error-handling.md)
