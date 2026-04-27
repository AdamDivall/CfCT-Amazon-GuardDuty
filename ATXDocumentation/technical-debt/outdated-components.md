# Outdated Components — CfCT-Amazon-GuardDuty

---

## Component Status Overview

| Component | Current Version | Latest Available | Status | Severity |
|---|---|---|---|---|
| Python Runtime | 3.12 | 3.13 | ✅ Supported | — |
| boto3 | Unpinned (Lambda-provided) | Latest | ⚠️ No version control | Medium |
| cfnresponse | Unpinned (bundled in ZIP) | Latest | ⚠️ No version control | Medium |
| botocore | Transitive (via boto3) | Latest | ⚠️ No version control | Low |
| CloudFormation Format | 2010-09-09 | 2010-09-09 | ✅ Current (only version) | — |
| Lambda Architecture | x86_64 | x86_64 / arm64 | ✅ Acceptable | — |

---

## Detailed Component Analysis

### Python 3.12 Runtime
**Status:** ✅ Supported and Current
**EOL:** Not yet scheduled (Python 3.12 was released October 2023)
**Lambda Support:** Active — Python 3.12 is a supported Lambda runtime
**Assessment:** No action needed. Python 3.13 is available but upgrading is not urgent.
**Severity:** —

### boto3 (AWS SDK for Python)
**Status:** ⚠️ Not Pinned
**Defined In:** Not specified anywhere; relies on Lambda runtime pre-installed version
**Risk:** The Lambda Python 3.12 runtime includes a specific boto3 version that AWS updates periodically. Since no version is pinned:
- Cannot guarantee consistent behavior across deployments
- Cannot audit for known vulnerabilities in specific versions
- Cannot reproduce exact runtime behavior locally
**Severity:** Medium
**Recommendation:** Add `requirements.txt` with pinned boto3 version and bundle in deployment ZIP

### cfnresponse
**Status:** ⚠️ Not Pinned
**Defined In:** Bundled in `guardduty.zip` — no version documented
**Risk:** The cfnresponse module must be explicitly included in the deployment package. Without version tracking:
- Cannot verify compatibility with updates
- Cannot audit for security issues
**Severity:** Medium
**Recommendation:** Pin version in `requirements.txt` and include in build process

### botocore
**Status:** ⚠️ Transitive dependency — no version control
**Risk:** Comes with boto3 in the Lambda runtime. The `ClientError` exception class from botocore is used throughout the code (Line 8).
**Severity:** Low
**Recommendation:** Controlled by pinning boto3 version

### CloudFormation Template Format
**Status:** ✅ Current
**Version:** `2010-09-09` (the only CloudFormation template format version)
**Assessment:** No action needed. This is the current and only format version.

---

## Dependency Management Gap

**Critical Finding:** There is no dependency specification file in this project:
- ❌ No `requirements.txt`
- ❌ No `Pipfile` / `Pipfile.lock`
- ❌ No `pyproject.toml`
- ❌ No `setup.py` / `setup.cfg`
- ❌ No `poetry.lock`
- ❌ No documented build process for `guardduty.zip`

This means:
1. **No reproducible builds** — Cannot guarantee identical deployments
2. **No vulnerability scanning** — Cannot run automated dependency checks
3. **No audit trail** — Cannot track which dependency versions are in production
4. **No lock file** — Even if versions were specified, no lock ensures transitive consistency

---

## Related Documentation

- [Technical Debt Report](../technical-debt-report.md)
- [Summary](summary.md)
- [Maintenance Burden](maintenance-burden.md)
- [Remediation Plan](remediation-plan.md)
