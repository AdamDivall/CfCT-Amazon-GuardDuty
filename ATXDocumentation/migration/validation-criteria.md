# Validation Criteria

> **Related**: [Component Order](./component-order.md) | [Test Specifications](./test-specifications.md) | [Technical Debt Report](../technical-debt-report.md)

## Overview

This document defines the success criteria for validating a successful migration of the CfCT Amazon GuardDuty integration.

---

## Mandatory Validation Criteria

### V-1: CloudFormation Stack Deployment
| Criterion | Validation Method |
|---|---|
| Stack deploys to `CREATE_COMPLETE` or `UPDATE_COMPLETE` state | AWS Console / CLI: `aws cloudformation describe-stacks` |
| No rollback events during deployment | Stack events show no `ROLLBACK` status |
| Custom Resource invokes Lambda successfully | Stack events show `Custom::EnableGuardDuty` in `CREATE_COMPLETE` |

### V-2: Lambda Function Runtime
| Criterion | Validation Method |
|---|---|
| Lambda runtime matches target (e.g., `python3.12`) | `aws lambda get-function-configuration --function-name Lambda-Enable-GuardDuty` |
| Lambda invocation succeeds without import errors | CloudWatch Logs show no `ImportError` or `ModuleNotFoundError` |
| Lambda completes within timeout (600s) | CloudWatch Metrics: Duration < 600000ms |

### V-3: GuardDuty Configuration
| Criterion | Validation Method |
|---|---|
| GuardDuty detector exists in Management Account (per CT region) | `aws guardduty list-detectors --region {region}` |
| Delegated admin is correctly configured | `aws guardduty list-organization-admin-accounts` returns expected Account ID |
| Publishing destination points to correct S3 bucket | `aws guardduty list-publishing-destinations` shows S3 type with correct ARN |
| Organization auto-enable is ON | `aws guardduty describe-organization-configuration` shows `AutoEnable: true` |
| All ACTIVE accounts are GuardDuty members | `aws guardduty list-members` returns all expected accounts |
| S3 protection is enabled for all members | Member detector data sources show S3Logs enabled |

### V-4: S3 Bucket Configuration
| Criterion | Validation Method |
|---|---|
| Bucket exists with correct name | `aws s3api head-bucket --bucket guardduty-{acct}-{region}` |
| Bucket policy has 5 required statements | `aws s3api get-bucket-policy --bucket {name}` |
| Default encryption is SSE-KMS | `aws s3api get-bucket-encryption --bucket {name}` |
| Versioning is enabled | `aws s3api get-bucket-versioning --bucket {name}` shows `Status: Enabled` |
| Access logging is configured | `aws s3api get-bucket-logging --bucket {name}` shows target bucket |

### V-5: KMS Key Configuration
| Criterion | Validation Method |
|---|---|
| Key exists with alias `alias/ControlTowerGuardduty` | `aws kms describe-key --key-id alias/ControlTowerGuardduty` |
| Key rotation is enabled | `aws kms get-key-rotation-status --key-id {key-id}` shows `True` |
| Key policy has 4 required statements | `aws kms get-key-policy --key-id {key-id}` |

### V-6: EventBridge Integration
| Criterion | Validation Method |
|---|---|
| EventBridge rule exists and is ENABLED | `aws events describe-rule --name {rule-name}` |
| Rule targets the Lambda function | `aws events list-targets-by-rule --rule {rule-name}` |
| Lambda permission allows EventBridge | `aws lambda get-policy --function-name Lambda-Enable-GuardDuty` |

---

## Post-Migration Validation Criteria

### V-7: Deprecated API Migration (if applicable)
| Criterion | Validation Method |
|---|---|
| No `DataSources` parameter usage in code | Static code analysis: `grep -r "DataSources" lambda/` returns empty |
| `Features` parameter used in all detector/org config | Code review confirms `Features` in update calls |

### V-8: Error Handling Improvements (if applicable)
| Criterion | Validation Method |
|---|---|
| No bare `except Exception` in critical paths | Static code analysis: count of `except Exception` reduced |
| `ClientError` used for AWS API error handling | Code review |

### V-9: Operational Readiness
| Criterion | Validation Method |
|---|---|
| CloudWatch Logs capture Lambda execution | Log group `/aws/lambda/Lambda-Enable-GuardDuty` contains recent logs |
| No error messages in latest execution logs | CloudWatch Logs inspection |
| Lambda error rate is 0% | CloudWatch Metrics: Errors = 0 |

---

## Rollback Criteria

Migration should be rolled back if ANY of the following are true:

| Trigger | Action |
|---|---|
| CloudFormation stack enters `ROLLBACK_COMPLETE` | Investigate and fix before re-attempting |
| Lambda function fails to invoke (import errors) | Revert to previous Lambda package |
| GuardDuty detectors are not created in all regions | Investigate API errors in CloudWatch Logs |
| S3 bucket creation fails | Check IAM permissions and bucket naming |
| KMS key creation fails | Check KMS permissions and key policy |
| cfnresponse sends FAILED to CloudFormation | Review Lambda error output |

---

## Validation Checklist

- [ ] CloudFormation stack is in `CREATE_COMPLETE` / `UPDATE_COMPLETE`
- [ ] Lambda runtime is target version
- [ ] Lambda invokes without errors
- [ ] GuardDuty detector exists in all CT regions (Management Account)
- [ ] Delegated admin correctly configured
- [ ] Publishing destination configured per region
- [ ] All ACTIVE accounts are GuardDuty members
- [ ] S3 bucket exists with correct policy, encryption, versioning, logging
- [ ] KMS key exists with rotation enabled
- [ ] EventBridge rule is ENABLED and targets Lambda
- [ ] CloudWatch Logs show successful execution
- [ ] No error messages in execution logs
