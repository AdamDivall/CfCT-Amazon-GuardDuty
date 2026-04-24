# Architectural Patterns

> **Related**: [System Overview](./system-overview.md) | [Components](./components.md) | [Dependencies](./dependencies.md) | [Workflows](../behavior/workflows.md)

## 1. CloudFormation Custom Resource Pattern

**Location**: `enable-guardduty.yaml` → `CustomResourceEnableGuardDuty` and `LambdaEnableGuardDuty`

### Description
The solution uses the CloudFormation Custom Resource pattern to execute imperative logic (Lambda function) as part of a declarative infrastructure deployment. The Custom Resource lifecycle (Create, Update, Delete) maps directly to the GuardDuty enable/disable operations.

### Implementation
- `Custom::EnableGuardDuty` resource references the Lambda function ARN as `ServiceToken`
- Lambda receives `RequestType` in the event payload: `Create`, `Update`, or `Delete`
- Lambda sends success/failure response via `cfnresponse.send()`
- Stack operations block until Lambda responds or times out

### Pattern Characteristics
- **Trigger**: Stack lifecycle events (Create/Update/Delete)
- **Response**: Synchronous — CloudFormation waits for callback
- **Timeout**: Lambda 600s + CloudFormation Custom Resource timeout

---

## 2. Multi-Account Fan-Out Pattern

**Location**: `lambda/index.py` → `lambda_handler()`, `enable_guardduty_member()`, `disable_guardduty_member()`

### Description
The solution implements a fan-out pattern where a single Lambda invocation orchestrates operations across all AWS accounts in the organization. It iterates through all accounts and all governed regions to configure GuardDuty.

### Implementation
- `get_all_accounts()` enumerates all ACTIVE accounts via AWS Organizations
- For each region in the intersection of CT and GD regions:
  - Enable path: `enable_guardduty_member()` batch-creates members (50 at a time)
  - Disable path: `disable_guardduty_member()` assumes role into each account individually

### Pattern Characteristics
- **Scale factor**: Accounts × Regions
- **Batching**: Members created in batches of 50 via `chunks()` utility
- **Limitation**: Single Lambda execution handles all accounts; no parallelism

---

## 3. Delegated Administrator Pattern

**Location**: `lambda/index.py` → `enable_guardduty_master()`, `disable_guardduty_master()`

### Description
Uses AWS Organizations delegated administrator feature to separate GuardDuty management from the Organization management account. The management account delegates GuardDuty administration to a dedicated security account.

### Implementation
1. Management account creates a GuardDuty detector in its own account
2. Management account calls `enable_organization_admin_account()` to delegate admin
3. All subsequent GuardDuty configuration is performed from the delegated admin account
4. On teardown, `disable_organization_admin_account()` revokes delegation

### Pattern Characteristics
- **Separation of concerns**: Management account only delegates; admin account manages
- **Security**: Reduces permissions needed in management account
- **AWS Best Practice**: Aligns with AWS recommended multi-account security patterns

---

## 4. Cross-Account Role Assumption Pattern

**Location**: `lambda/index.py` → `assume_role()`

### Description
Uses AWS STS AssumeRole to obtain temporary credentials for operations in other AWS accounts. Leverages the `AWSControlTowerExecution` role that Control Tower pre-provisions in all managed accounts.

### Implementation
```
Management Account (Lambda) 
  → STS AssumeRole → GuardDuty Master Account
  → STS AssumeRole → Log Archive Account
  → STS AssumeRole → Each Member Account (disable path only)
```

### Pattern Characteristics
- **Pre-requisite**: `AWSControlTowerExecution` role must exist in target accounts
- **IAM Condition**: Role assumption is scoped by Organization ID
- **Session Name**: `EnableGuardDuty` (fixed, not parameterized)
- **Credential Lifetime**: Default STS duration (1 hour)

---

## 5. Event-Driven Automation Pattern (Control Tower Lifecycle)

**Location**: `enable-guardduty.yaml` → `LifeCycleRuleGuardDuty`; `lambda/index.py` → `lambda_handler()` (else branch)

### Description
The solution integrates with AWS Control Tower lifecycle events via Amazon EventBridge to automatically configure GuardDuty when new accounts are created through the Account Factory.

### Implementation
- EventBridge rule matches:
  - Source: `aws.controltower`
  - Detail type: `AWS Service Event via CloudTrail`
  - Event name: `CreateManagedAccount`
- Lambda invocation does not contain `RequestType` → enters EventBridge handler path
- Same enable logic as CloudFormation Create path is executed

### Pattern Characteristics
- **Fully automated**: No manual intervention needed for new accounts
- **Idempotent**: GuardDuty enable operations handle pre-existing configurations
- **Limitation**: Only handles `CreateManagedAccount`; not triggered for account updates or deletions

---

## 6. Infrastructure as Code with Parameter-Driven Configuration

**Location**: `enable-guardduty.yaml`, `enable-guardduty.json`

### Description
The solution is fully defined as Infrastructure as Code using CloudFormation with externalized parameters. The CfCT framework handles deployment via StackSets.

### Implementation
- CloudFormation template defines all resources declaratively
- 6 parameters externalized to `enable-guardduty.json` for environment-specific configuration
- CfCT `manifest.yaml` controls deployment targets and regions

### Pattern Characteristics
- **Repeatable**: Same template deployable across environments
- **Auditable**: Infrastructure changes tracked via CloudFormation change sets
- **Customizable**: Parameter-driven configuration without template modification

---

## 7. Idempotent Resource Creation Pattern

**Location**: `lambda/index.py` → `create_kms_key()`, `enable_guardduty_master()`, `create_s3_destination()`

### Description
Resource creation functions check for existing resources before creating new ones, enabling safe re-execution (CloudFormation Update events or EventBridge re-triggers).

### Implementation
- **KMS Key**: Checks for existing alias (`alias/ControlTowerGuardduty`) before creating
- **GuardDuty Detector**: Checks `list_detectors()` before creating
- **Delegated Admin**: Checks `list_organization_admin_accounts()` before delegating
- **S3 Bucket**: Catches exception on `create_bucket()` if bucket already exists
- **Publishing Destination**: Checks existing destinations; creates or updates accordingly

### Anti-Pattern Note
The S3 bucket idempotency uses exception-based control flow (`except Exception: print("already exists")`) rather than explicit existence checks, which is fragile.

---

## 8. Region-Aware Deployment Pattern

**Location**: `lambda/index.py` → `get_control_tower_regions()`, `lambda_handler()` region loop

### Description
Rather than enabling GuardDuty in all AWS regions, the solution discovers and operates only in regions governed by Control Tower. This reduces costs and aligns security tool deployment with governance boundaries.

### Implementation
1. `get_control_tower_regions()` queries CloudFormation StackSet `AWSControlTowerBP-BASELINE-CLOUDWATCH`
2. Extracts unique regions from stack instances
3. Main loop filters: `for region in control_tower_regions: if region in guardduty_regions`
4. Intersection of CT regions and GD-supported regions determines deployment scope

### Pattern Characteristics
- **Cost-effective**: No GuardDuty charges in non-governed regions
- **Governance-aligned**: Security tools match Control Tower scope
- **Fallback**: Hardcoded `{'us-east-1', 'eu-west-2'}` if StackSet query fails
