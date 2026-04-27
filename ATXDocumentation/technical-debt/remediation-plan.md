# Remediation Plan — CfCT-Amazon-GuardDuty

---

## Prioritized Action Items

### Priority 1 — High Impact, Low Effort

#### RP-1: Create `requirements.txt` (Severity: Medium)
**What:** Create a `requirements.txt` file in the project root with pinned dependency versions.
**Why:** Enables reproducible builds, vulnerability scanning, and dependency auditing.
**How:**
```
boto3>=1.34.0,<2.0.0
cfnresponse>=1.1.0
```
**Verification:** Run `pip install -r requirements.txt` successfully in a Python 3.12 environment.

#### RP-2: Make Fallback Regions Configurable (Severity: Medium)
**What:** Replace hardcoded fallback regions in `get_control_tower_regions()` with an environment variable.
**Why:** Allows deployment-specific configuration without code changes.
**How:** Add `FALLBACK_REGIONS` environment variable (comma-separated). Update CloudFormation template to include the new environment variable. Parse in code: `os.environ.get('FALLBACK_REGIONS', 'us-east-1,eu-west-2').split(',')`.
**Verification:** Deploy with custom fallback regions and verify they are used when StackSet lookup fails.

#### RP-3: Add cfn-lint and cfn-nag Validation (Severity: Low)
**What:** Add CloudFormation template validation tooling.
**Why:** Catches template errors and security issues before deployment.
**How:** Install `cfn-lint` and `cfn_nag`. Add to a pre-commit hook or CI/CD pipeline.
**Verification:** `cfn-lint enable-guardduty.yaml` returns clean or only known warnings.

---

### Priority 2 — High Impact, Moderate Effort

#### RP-4: Add Automated Testing (Severity: Medium)
**What:** Create a test suite using pytest with moto or botocore.stub.Stubber for AWS service mocking.
**Why:** Enables safe refactoring, regression detection, and CI/CD integration.
**How:**
1. Add `pytest`, `moto`, `pytest-cov` to dev dependencies
2. Create `tests/` directory with test modules
3. Write unit tests for each function (see [Test Specifications](../migration/test-specifications.md))
4. Write integration tests for enable/disable workflows
**Verification:** `pytest` passes with coverage report showing all functions tested.

#### RP-5: Create Build Script for `guardduty.zip` (Severity: Low)
**What:** Add a Makefile or shell script to build the Lambda deployment package from source.
**Why:** Enables reproducible builds and removes binary from source control.
**How:**
```makefile
build:
    pip install -r requirements.txt -t package/
    cp lambda/index.py package/
    cd package && zip -r ../guardduty.zip .
```
**Verification:** Built ZIP produces identical Lambda behavior to current artifact.

---

### Priority 3 — Medium Impact, Significant Effort

#### RP-6: Modularize Lambda Function (Severity: Low)
**What:** Split `lambda/index.py` into separate modules.
**Why:** Improves testability, readability, and maintainability as the solution grows.
**How:** Extract into:
- `lambda/handler.py` — Entry point and routing
- `lambda/guardduty.py` — GuardDuty operations
- `lambda/s3.py` — S3 bucket management
- `lambda/kms.py` — KMS key management
- `lambda/utils.py` — Shared utilities
**Verification:** All existing functionality preserved; module-level unit tests pass.

#### RP-7: Add Custom Retry Logic (Severity: Low)
**What:** Implement custom retry configuration for critical AWS API operations.
**Why:** Transient failures in multi-account/multi-region operations should be retried before declaring failure.
**How:** Use `botocore.config.Config(retries={'max_attempts': 5, 'mode': 'adaptive'})` for critical clients. Consider exponential backoff for `create_members` and `update_member_detectors`.
**Verification:** Verify improved resilience under simulated throttling conditions.

#### RP-8: Improve Error Propagation in Delete Path (Severity: Low)
**What:** Ensure `disable_guardduty_master()` errors propagate to the cfnresponse handler.
**Why:** Currently, the delete path may signal SUCCESS even when admin disablement fails.
**How:** Let the `ClientError` in `disable_guardduty_master()` propagate or collect errors and report them.
**Verification:** Verify that failed admin disablement causes cfnresponse.FAILED.

---

## Implementation Order

```
RP-1 (requirements.txt)
  └─► RP-5 (build script)
        └─► RP-4 (testing)
              └─► RP-6 (modularize)

RP-2 (fallback regions) — Independent
RP-3 (cfn-lint) — Independent
RP-7 (retry logic) — After RP-4
RP-8 (error propagation) — After RP-4
```

---

## Related Documentation

- [Technical Debt Report](../technical-debt-report.md)
- [Summary](summary.md)
- [Outdated Components](outdated-components.md)
- [Maintenance Burden](maintenance-burden.md)
- [Architecture Patterns (Anti-patterns)](../architecture/patterns.md)
