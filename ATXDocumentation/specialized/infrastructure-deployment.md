# Infrastructure Deployment — CfCT-Amazon-GuardDuty

> **Source:** [`enable-guardduty.yaml`](../../enable-guardduty.yaml) | [`enable-guardduty.json`](../../enable-guardduty.json) | [`readme.md`](../../readme.md)

---

## Deployment Model: Customizations for Control Tower (CfCT)

This solution is designed to be deployed via **Customizations for Control Tower**, which uses CloudFormation StackSets to deploy resources to specified accounts and regions.

### CfCT Manifest Configuration

```yaml
- name: Enable-Amazon-GuardDuty
  description: "CloudFormation Template to Enable Amazon GuardDuty for the Organization"
  resource_file: templates/enable-guardduty.yaml
  parameter_file: parameters/enable-guardduty.json
  deploy_method: stack_set
  deployment_targets:
    accounts:
      - <Management Account ID or Logical Name>
  regions:
    - <Control Tower Home Region>
```

### Key Deployment Constraints

| Constraint | Reason |
|---|---|
| **Target: Management Account only** | Lambda uses Management Account APIs (Organizations, GuardDuty admin delegation, CloudFormation StackSet listing) |
| **Region: CT Home Region only** | Single Lambda deployment; multi-region operations handled in code |
| **Deploy Method: stack_set** | CfCT standard deployment method |

---

## Pre-Deployment Requirements

1. **S3 Bucket for Lambda Code**: Create an S3 bucket in the CT home region and upload `guardduty.zip`
2. **Parameter Values**: Populate all 6 parameters in `enable-guardduty.json`
3. **AWSControlTowerExecution Role**: Must exist in all member accounts (default with Control Tower)
4. **CfCT Deployed**: Customizations for Control Tower must be operational

---

## CloudFormation Stack Lifecycle

### Create
1. CloudFormation creates IAM Role, Lambda, Log Group, EventBridge Rule, Permission
2. Custom Resource invokes Lambda with `RequestType: Create`
3. Lambda enables GuardDuty across all CT regions

### Update
1. CloudFormation updates resources as needed
2. Custom Resource invokes Lambda with `RequestType: Update`
3. Lambda re-runs enable workflow (idempotent — safe for existing resources)

### Delete
1. Custom Resource invokes Lambda with `RequestType: Delete`
2. Lambda disables GuardDuty members and removes delegated admin
3. CloudFormation deletes resources (IAM Role retained via DeletionPolicy)
4. S3 bucket and KMS key intentionally NOT deleted

---

## Control Tower Integration Points

| Integration Point | Mechanism | Purpose |
|---|---|---|
| **Region Discovery** | `cloudformation:ListStackInstances` on `AWSControlTowerBP-BASELINE-CLOUDWATCH` | Identify governed regions |
| **Account Discovery** | `organizations:ListAccounts` | Enumerate all organization accounts |
| **Cross-Account Access** | `AWSControlTowerExecution` IAM role | Pre-provisioned by CT in all accounts |
| **New Account Enrollment** | EventBridge Rule on `CreateManagedAccount` | Automatic GuardDuty enrollment |

---

## Related Documentation

- [System Overview](../architecture/system-overview.md)
- [Components](../architecture/components.md)
- [AWS Service Patterns](aws-service-patterns.md)
