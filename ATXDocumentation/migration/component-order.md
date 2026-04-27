# Component Migration Order — CfCT-Amazon-GuardDuty

> **Based on dependency analysis of:** [`lambda/index.py`](../../lambda/index.py) | [`enable-guardduty.yaml`](../../enable-guardduty.yaml)

---

## Migration Order

The following order ensures that each component is migrated only after its dependencies are in place. This order applies to both code refactoring/migration and infrastructure changes.

### Phase 1: Foundation (No Internal Dependencies)

#### 1.1 Utility Functions
- `get_partition()` — Pure STS call, no dependencies on other functions
- `chunks()` — Pure utility, no external dependencies
- `assume_role()` — Depends only on `get_partition()`

**Rationale:** These are foundational utilities used by all other components. They must be migrated first.

#### 1.2 Discovery Functions
- `get_control_tower_regions()` — CloudFormation API only
- `get_all_accounts()` — Organizations API only

**Rationale:** Read-only discovery functions with no downstream dependencies.

---

### Phase 2: Infrastructure Components

#### 2.1 KMS Key Management
- `create_kms_key()` — Depends on `get_partition()` only
- Creates/retrieves encryption key for GuardDuty findings

**Rationale:** KMS key is required before S3 bucket configuration (encryption).

#### 2.2 S3 Bucket Configuration
- `create_s3_destination()` — Depends on `get_partition()`, `assume_role()`, `create_kms_key()`
- Creates/configures S3 bucket with encryption, policy, versioning, logging

**Rationale:** S3 bucket depends on KMS key. Must be created before GuardDuty publishing destination.

---

### Phase 3: GuardDuty Core

#### 3.1 GuardDuty Detector Management
- `enable_guardduty_master()` — Creates detector in Management Account, delegates admin
- No dependency on S3 or KMS

**Rationale:** Detector must exist before configuring publishing or enrolling members.

#### 3.2 Member Account Enrollment
- `enable_guardduty_member()` — Depends on detector, S3 destination, and KMS key
- Configures publishing destination, features, organization config, enrolls members

**Rationale:** Depends on all Phase 1-3.1 components.

---

### Phase 4: Disable Operations

#### 4.1 Member Disablement
- `disable_guardduty_member()` — Depends on `assume_role()`
- Deletes detectors in member accounts

#### 4.2 Admin Disablement
- `disable_guardduty_master()` — No function dependencies
- Removes delegated admin

**Rationale:** Disable operations must be migrated separately to ensure cleanup capabilities.

---

### Phase 5: Orchestration

#### 5.1 Workflow Orchestration
- `_enable_guardduty_workflow()` — Orchestrates all enable operations
- `lambda_handler()` — Entry point, routes events, calls all operations

#### 5.2 CloudFormation Template
- `enable-guardduty.yaml` — Defines all AWS resources
- Must be updated last to reflect any Lambda code changes

**Rationale:** Orchestration layer depends on all other components.

---

## Dependency Graph

```
Phase 1 ──► Phase 2 ──► Phase 3 ──► Phase 4 ──► Phase 5

get_partition ─┐
chunks ────────┤
assume_role ───┤
get_ct_regions ┤
get_accounts ──┘
                └──► create_kms_key ─┐
                     create_s3 ──────┤
                                     └──► enable_gd_master ─┐
                                          enable_gd_member ─┤
                                                            └──► _enable_workflow ─┐
                                          disable_gd_member ┤                      │
                                          disable_gd_master ┘                      │
                                                                                   └──► lambda_handler
                                                                                        CFN template
```

---

## Related Documentation

- [Test Specifications](test-specifications.md)
- [Validation Criteria](validation-criteria.md)
- [Architecture Dependencies](../architecture/dependencies.md)
- [Program Structure](../reference/program-structure.md)
