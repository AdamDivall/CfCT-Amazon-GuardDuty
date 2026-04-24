> ⚠️ **Early Access**: Behavior documentation is in early access. Please review critically.

# Workflows

> **Related**: [Business Logic](./business-logic.md) | [Decision Logic](./decision-logic.md) | [Error Handling](./error-handling.md) | [Patterns](../architecture/patterns.md)

This document describes application-level workflows only. Build, test, CI/CD, and publish workflows are excluded.

---

## Workflow 1: Enable GuardDuty (CloudFormation Create/Update)

**Trigger**: CloudFormation Custom Resource with `RequestType: Create` or `RequestType: Update`
**Source**: `lambda/index.py` → `lambda_handler()` lines 30-52

### Steps

```
1. INITIALIZE
   ├── Query all GuardDuty-supported AWS regions
   ├── Discover Control Tower governed regions (via StackSet introspection)
   ├── Assume role into GuardDuty Master Account
   └── List all ACTIVE accounts in the Organization

2. CREATE S3 DESTINATION
   ├── Assume role into Log Archive Account
   ├── Determine bucket region and naming
   ├── Create KMS key in GuardDuty Master Account (if not exists)
   ├── Create S3 bucket in Log Archive Account (if not exists)
   ├── Apply bucket policy (GuardDuty access, encryption enforcement, HTTPS)
   ├── Configure SSE-KMS encryption
   ├── Enable versioning
   └── Configure access logging

3. FOR EACH Control Tower Region (if GuardDuty supported):
   │
   ├── 3a. CONFIGURE MASTER (Management Account)
   │   ├── Check for existing GuardDuty detector
   │   ├── Create detector if not exists
   │   ├── Check for existing delegated admin
   │   ├── Delegate admin to GuardDuty Master Account if needed
   │   └── Return skipregion flag
   │
   └── 3b. CONFIGURE MEMBERS (GuardDuty Master Account) [if not skipped]
       ├── Get detector ID in delegated admin account
       ├── Create or update publishing destination (S3)
       ├── Update detector to enable S3 + EKS audit logs
       ├── Update organization config (auto-enable for new members)
       ├── Batch create members (groups of 50)
       └── Batch enable S3 protection on member detectors

4. RESPOND
   └── Send cfnresponse.SUCCESS to CloudFormation
```

### Error Behavior
- `ClientError` in enable flow → print error, send `cfnresponse.FAILED`
- cfnresponse.SUCCESS sent after successful completion of all regions

---

## Workflow 2: Disable GuardDuty (CloudFormation Delete)

**Trigger**: CloudFormation Custom Resource with `RequestType: Delete`
**Source**: `lambda/index.py` → `lambda_handler()` lines 55-70

### Steps

```
1. INITIALIZE
   ├── Query all GuardDuty-supported AWS regions
   ├── Discover Control Tower governed regions
   ├── Assume role into GuardDuty Master Account
   └── List all ACTIVE accounts in the Organization

2. FOR EACH Control Tower Region (if GuardDuty supported):
   │
   └── DISABLE MEMBERS
       └── For each ACTIVE account:
           ├── Assume role into the member account
           ├── List detectors in the region
           ├── Delete the detector
           └── Log the action

3. DISABLE MASTER
   └── Disable delegated admin for GuardDuty (single call, not per-region)

4. RESPOND
   └── Send cfnresponse.SUCCESS to CloudFormation
```

### Error Behavior
- `ClientError` in disable flow → print error, send `cfnresponse.FAILED`
- S3 bucket and KMS key are deliberately NOT deleted (compliance retention)

### Key Differences from Enable Flow
- Disable iterates per-account (assumes role into each), not batch-based
- Disable master happens AFTER disabling all members (dependency order)
- No S3/KMS cleanup

---

## Workflow 3: New Account Onboarding (EventBridge)

**Trigger**: EventBridge rule matching Control Tower `CreateManagedAccount` lifecycle event
**Source**: `lambda/index.py` → `lambda_handler()` lines 73-90

### Steps

```
1. INITIALIZE (identical to Enable workflow)
   ├── Query all GuardDuty-supported AWS regions
   ├── Discover Control Tower governed regions
   ├── Assume role into GuardDuty Master Account
   └── List all ACTIVE accounts in the Organization

2. CREATE S3 DESTINATION (identical to Enable workflow)
   └── (Idempotent — existing bucket/key will be detected and reused)

3. FOR EACH Control Tower Region (if GuardDuty supported):
   │
   ├── 3a. CONFIGURE MASTER (idempotent — already configured)
   │   └── Returns skipregion=False (detector and admin already exist)
   │
   └── 3b. CONFIGURE MEMBERS (includes new account)
       ├── Publishing destination already exists → update
       ├── Organization config already set → update (no-op)
       ├── create_members includes the new account in the batch
       └── S3 protection enabled for all members including new

4. NO RESPONSE (no cfnresponse — EventBridge invocation)
```

### Key Characteristics
- Runs the FULL enable flow for ALL accounts, not just the new account
- Idempotent operations ensure existing accounts are not disrupted
- No CloudFormation callback — success/failure only visible in CloudWatch Logs
- No error handling wrapper around EventBridge path (exceptions propagate to Lambda runtime)

---

## Workflow Comparison Matrix

| Aspect | Enable (CFN) | Disable (CFN) | New Account (EB) |
|---|---|---|---|
| **Trigger** | CFN Create/Update | CFN Delete | EventBridge |
| **S3 Bucket** | Create | Retain | Reuse (idempotent) |
| **KMS Key** | Create | Retain | Reuse (idempotent) |
| **Detectors** | Create | Delete | Create (idempotent) |
| **Delegated Admin** | Enable | Disable | No-op (already set) |
| **Members** | Batch create | Per-account delete | Batch create (idempotent) |
| **Response** | cfnresponse | cfnresponse | None |
| **Error Handling** | ClientError → FAILED | ClientError → FAILED | Unhandled (Lambda error) |
