> ⚠️ **Early Access**: Behavior documentation is in early access. Please review critically.

# Business Logic

> **Related**: [Workflows](./workflows.md) | [Decision Logic](./decision-logic.md) | [Error Handling](./error-handling.md) | [Components](../architecture/components.md)

This document captures ALL business rules for every function in `lambda/index.py`.

---

## 1. `lambda_handler(event, context)` — Lines 12-90

### Business Rules
1. **Initialization**: On every invocation, the handler:
   - Queries all GuardDuty-supported regions via `boto3.Session().get_available_regions('guardduty')`
   - Discovers Control Tower governed regions via `get_control_tower_regions()`
   - Assumes role into GuardDuty Master Account via `assume_role()`
   - Lists all active organization accounts via `get_all_accounts()`

2. **CloudFormation Event Routing**: If `'RequestType'` key exists in the event:
   - `Create` or `Update` → Execute the full **enable** flow
   - `Delete` → Execute the full **disable** flow
   - After either path, send `cfnresponse.SUCCESS` to CloudFormation

3. **EventBridge Event Handling**: If `'RequestType'` key is NOT in the event:
   - Print "Invoked by Amazon EventBridge Rule"
   - Execute the same **enable** flow as CloudFormation Create/Update
   - No cfnresponse is sent (EventBridge invocations don't use CloudFormation callbacks)

4. **Enable Flow Orchestration** (duplicated in both paths):
   - Call `create_s3_destination()` to set up the findings bucket
   - Initialize `skipregion = False`
   - Loop through each Control Tower region:
     - If region is in GuardDuty's supported regions:
       - Call `enable_guardduty_master(region)` → returns `skipregion` boolean
       - If `skipregion` is `True`: skip to next region (`continue`)
       - If `skipregion` is `False`: call `enable_guardduty_member()` with full context

5. **Disable Flow Orchestration**:
   - Loop through each Control Tower region:
     - If region is in GuardDuty's supported regions:
       - Call `disable_guardduty_member()` for each region
   - After all regions processed, call `disable_guardduty_master()` once

---

## 2. `get_control_tower_regions()` — Lines 92-108

### Business Rules
1. **Region Discovery Method**: Queries the `AWSControlTowerBP-BASELINE-CLOUDWATCH` StackSet to discover which regions Control Tower governs
2. **StackSet Introspection**: Iterates through StackSet instances, collecting unique region values from `stack['Region']`
3. **Fallback Behavior**: If StackSet query fails for any reason, falls back to a hardcoded set: `{'us-east-1', 'eu-west-2'}`
4. **Return Format**: Returns a deduplicated list of region strings
5. **Logging**: Prints the discovered region list

---

## 3. `assume_role(aws_account_id, role_to_assume)` — Lines 110-132

### Business Rules
1. **Role ARN Construction**: Builds ARN as `arn:aws:iam::{aws_account_id}:role/{role_to_assume}`
2. **Session Name**: Fixed session name `'EnableGuardDuty'` for all assumed role sessions
3. **Session Creation**: Creates a new `boto3.Session` using the temporary credentials (AccessKeyId, SecretAccessKey, SessionToken)
4. **Credential Scope**: Returns a session object that callers use to create service-specific clients
5. **Logging**: Prints the assumed account ID

---

## 4. `get_all_accounts()` — Lines 134-155

### Business Rules
1. **Pagination**: Uses token-based pagination to retrieve all accounts from AWS Organizations
2. **ACTIVE Filtering**: Only returns accounts with `Status == 'ACTIVE'`; suspended/pending accounts are excluded
3. **Data Enrichment**: Returns full account objects (Id, Email, Name, Status, etc.)
4. **Scope**: Queries from the Management Account context (no role assumption needed)

---

## 5. `create_s3_destination(sts_session)` — Lines 157-254

### Business Rules
1. **Account Context Switch**: Assumes role into the Log Archive Account (not the GuardDuty Master Account)
2. **Bucket Naming**: `guardduty-{account_id}-{region}` where account_id is the Log Archive Account
3. **Region-Aware Bucket Creation**:
   - If `bucket_region` is in `allowed_regions` list → use `LocationConstraint: bucket_region`
   - Else if `bucket_region` starts with `'eu'` → use `LocationConstraint: 'EU'`
   - Else (defaults to `us-east-1`) → no LocationConstraint (S3 default)
4. **KMS Key Creation**: Calls `create_kms_key()` in the GuardDuty Master Account with the determined bucket region
5. **Idempotent Bucket Creation**: If bucket already exists, catches exception and continues (assumes bucket is correctly configured)
6. **Bucket Policy Application**: 5-statement policy enforcing:
   - GuardDuty service read access (ACL, List, Location)
   - GuardDuty service write access (PutObject)
   - Deny unencrypted uploads (require aws:kms)
   - Deny incorrect KMS key (require the specific key ARN)
   - Deny non-HTTPS access
7. **Encryption Configuration**: SSE-KMS with the created KMS key as default encryption
8. **Versioning**: Enabled with MFADelete disabled
9. **Access Logging**: Targets `aws-controltower-s3-access-logs-{account_id}-{region}` with prefix `guardduty-logs`
10. **Return Value**: Dictionary with `DestinationArn` (S3 bucket ARN) and `KmsKeyArn`

---

## 6. `create_kms_key(session, region)` — Lines 256-315

### Business Rules
1. **Idempotency Check**: First attempts `describe_key('alias/ControlTowerGuardduty')`:
   - If key exists → return existing key ARN
   - If describe fails → create new key
2. **Key Policy**: 4-statement policy:
   - Root account `kms:*` (full access for account root)
   - AWSControlTowerExecution role (key administration)
   - GuardDuty service (encrypt, decrypt, data key generation)
   - GuardDuty service (grant management, conditioned on AWS resource grants)
3. **Key Alias**: `alias/ControlTowerGuardduty` (fixed)
4. **Key Rotation**: Enabled immediately after creation
5. **Key Description**: `'The Encryption Key to Encrypt/Decrypt Amazon GuardDuty findings'`
6. **Region Scope**: Key is created in the specified region within the GuardDuty Master Account

---

## 7. `enable_guardduty_master(region)` — Lines 317-353

### Business Rules
1. **Account Context**: Operates in the Management Account (not the delegated admin)
2. **Detector Check**: If detectors already exist in the region, skips creation (logs "already enabled")
3. **Detector Creation**: Creates a new detector with `Enable=True` if none exists
4. **Skip Region Logic**: If any exception occurs during detector operations, sets `skipregion=True` and returns it (region will be skipped for member configuration)
5. **Delegated Admin Check**:
   - If delegated admin already matches `guardduty_master_account_id` → log and skip
   - If no delegated admin or different admin → call `enable_organization_admin_account()`
6. **Return Value**: `skipregion` boolean — `True` means skip this region, `False` means proceed

---

## 8. `enable_guardduty_member(session, region, destination_properties, accounts)` — Lines 355-399+

### Business Rules
1. **Account Context**: Operates in the GuardDuty Master Account (delegated admin)
2. **Detector ID**: Retrieves the first detector ID from `list_detectors()` (assumes single detector per region)
3. **Publishing Destination**:
   - If no destinations exist → create new publishing destination (S3 type)
   - If destinations exist → update the first destination
4. **Master Detector Configuration**: Updates detector with S3 Logs and Kubernetes Audit Logs enabled (via deprecated `DataSources` parameter)
5. **Organization Configuration**: Sets `AutoEnable=True` for new members; enables S3 and Kubernetes audit log auto-enablement
6. **Member Account Processing**:
   - Filters out the GuardDuty Master Account from the member list
   - Builds `details` list with `AccountId` and `Email` for each member
   - Batches into groups of 50 using `chunks()`
   - Calls `create_members()` for each batch
   - Tracks unprocessed accounts
7. **S3 Protection for Members**: For each batch of account IDs, calls `update_member_detectors()` to enable S3 protection
8. **Error Tracking**: Maintains `failed_accounts` and `s3_failed_accounts` lists (but doesn't act on them beyond logging)

---

## 9. `disable_guardduty_master()` — Lines ~401-413

### Business Rules
1. **Account Context**: Operates in the Management Account
2. **Single Operation**: Calls `disable_organization_admin_account()` with the `guardduty_master_account_id`
3. **No Region Loop**: Only disables the delegated admin once (not per-region)
4. **Error Handling**: Catches all exceptions and prints them

---

## 10. `disable_guardduty_member(session, region, accounts)` — Lines ~415-440

### Business Rules
1. **Per-Account Processing**: For each account in the org:
   - Assumes role into the member account
   - Lists detectors in the specified region
   - Deletes the first detector found
2. **Account Context**: Operates in each individual member account (not centrally)
3. **No Batch Operation**: Unlike enable, disable assumes role into each account individually
4. **Detector ID**: Uses the first detector ID from `list_detectors()`
5. **S3 Bucket Retention**: Deliberately does NOT delete the S3 findings bucket (retained for compliance)
6. **KMS Key Retention**: Does NOT delete KMS keys

---

## 11. `chunks(l, n)` — Line ~442-444

### Business Rules
1. **Generator Function**: Yields successive n-sized slices of list `l`
2. **Usage**: Batches member account details and IDs into groups of 50 for GuardDuty API calls
3. **Non-Destructive**: Does not modify the original list
