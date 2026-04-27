# Validation Criteria — CfCT-Amazon-GuardDuty

---

## Functional Validation

### FV-01: GuardDuty Enablement
| Criterion | Verification Method |
|---|---|
| GuardDuty detector exists in Management Account for each CT region | `guardduty:ListDetectors` per region |
| Delegated admin is set to `GuardDutyMasterAccountId` | `guardduty:ListOrganizationAdminAccounts` |
| All 6 protection features are ENABLED on delegated admin detector | `guardduty:GetDetector` — verify Features status |
| Organization configuration has `AutoEnableOrganizationMembers: NEW` | `guardduty:DescribeOrganizationConfiguration` |
| All 6 features have `AutoEnable: NEW` in org config | `guardduty:DescribeOrganizationConfiguration` |

### FV-02: Publishing Destination
| Criterion | Verification Method |
|---|---|
| Publishing destination exists for each region | `guardduty:ListPublishingDestinations` |
| Destination type is S3 | Check `DestinationType` field |
| Destination ARN points to correct S3 bucket | Check `DestinationProperties.DestinationArn` |
| KMS key ARN is correct | Check `DestinationProperties.KmsKeyArn` |

### FV-03: Member Enrollment
| Criterion | Verification Method |
|---|---|
| All ACTIVE accounts (except master) are enrolled as members | `guardduty:ListMembers` per region |
| All member detectors have 6 features ENABLED | `guardduty:GetMemberDetectors` per region |
| No unprocessed accounts (or documented exceptions) | Check Lambda CloudWatch Logs for warnings |

### FV-04: S3 Bucket Configuration
| Criterion | Verification Method |
|---|---|
| Bucket exists in Log Archive Account | `s3:HeadBucket` |
| Bucket name follows pattern `guardduty-{account}-{region}` | Verify bucket name |
| Bucket policy has 5 security statements | `s3:GetBucketPolicy` |
| Server-side encryption uses the correct KMS key | `s3:GetBucketEncryption` |
| Versioning is enabled | `s3:GetBucketVersioning` |
| Access logging is enabled | `s3:GetBucketLogging` |
| Access logging targets `aws-controltower-s3-access-logs-*` | Check `TargetBucket` |

### FV-05: KMS Key Configuration
| Criterion | Verification Method |
|---|---|
| Key exists with alias `alias/ControlTowerGuardduty` | `kms:DescribeKey` |
| Key rotation is enabled | `kms:GetKeyRotationStatus` |
| Key policy has 4 statements | `kms:GetKeyPolicy` |
| Key is enabled (not pending deletion) | Check `KeyState` |

### FV-06: Disable Operations
| Criterion | Verification Method |
|---|---|
| Member detectors are deleted in all regions | `guardduty:ListDetectors` per member per region |
| Delegated admin is removed | `guardduty:ListOrganizationAdminAccounts` |
| S3 bucket is NOT deleted (intentional retention) | `s3:HeadBucket` should succeed |
| KMS key is NOT deleted (intentional retention) | `kms:DescribeKey` should succeed |

---

## Non-Functional Validation

### NFV-01: IAM Permissions
| Criterion | Verification Method |
|---|---|
| Lambda IAM role has all required permissions | Review IAM policy attached to role |
| STS AssumeRole is scoped by Organization ID | Check condition in IAM policy |
| `AWSLambdaBasicExecutionRole` is attached | Check managed policies |

### NFV-02: Encryption
| Criterion | Verification Method |
|---|---|
| S3 bucket enforces KMS encryption | Bucket policy denies non-KMS uploads |
| S3 bucket enforces specific KMS key | Bucket policy denies wrong key |
| S3 bucket enforces HTTPS | Bucket policy denies non-HTTPS |
| KMS key has rotation enabled | `kms:GetKeyRotationStatus` returns `True` |

### NFV-03: Logging and Observability
| Criterion | Verification Method |
|---|---|
| CloudWatch Log Group exists | `logs:DescribeLogGroups` |
| Log retention is 90 days | Check `retentionInDays` |
| S3 access logging is enabled | `s3:GetBucketLogging` |
| Lambda logs include account IDs and regions | Review log output format |

### NFV-04: Resilience
| Criterion | Verification Method |
|---|---|
| Region failures don't halt entire workflow | Test with one failing region |
| Account failures don't halt batch processing | Test with one failing account |
| Control Tower StackSet failure uses fallback | Test without StackSet |
| Existing resources are handled idempotently | Run workflow twice |

### NFV-05: Performance
| Criterion | Verification Method |
|---|---|
| Lambda completes within 600s timeout | Monitor Lambda duration metric |
| Batch size of 50 respects API limits | No throttling errors in logs |
| Pagination handles large organizations | Test with 100+ accounts |

---

## Related Documentation

- [Component Order](component-order.md)
- [Test Specifications](test-specifications.md)
- [Security Patterns](../analysis/security-patterns.md)
