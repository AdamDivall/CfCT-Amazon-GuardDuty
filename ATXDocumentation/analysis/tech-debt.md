# Technical Debt Assessment — CfCT-Amazon-GuardDuty

> **Source:** [`lambda/index.py`](../../lambda/index.py) | [`enable-guardduty.yaml`](../../enable-guardduty.yaml)

---

## Comprehensive Assessment

### 1. Runtime and Framework Currency

| Component | Version | EOL Status | Severity |
|---|---|---|---|
| Python | 3.12 | Active support | ✅ No issue |
| boto3 | v3 (latest gen) | Active | ✅ No issue |
| cfnresponse | Latest gen | Active | ✅ No issue |
| CloudFormation | 2010-09-09 | Current | ✅ No issue |

**Assessment:** All runtimes and frameworks are current. No EOL or deprecation concerns.

---

### 2. Dependency Management

**Severity: Medium**

| Issue | Impact | Risk |
|---|---|---|
| No `requirements.txt` | Cannot reproduce builds | Medium |
| No version pinning | Version drift | Medium |
| No lock file | Transitive dependency inconsistency | Medium |
| Pre-built ZIP in repo | No audit trail | Low |
| No build documentation | Onboarding difficulty | Low |

---

### 3. Code Quality Metrics

| Metric | Value | Assessment |
|---|---|---|
| Total lines (Python) | 605 | ✅ Small, manageable |
| Functions per file | 13 | ⚠️ Could benefit from modularization |
| Max function length | 125 lines (`create_s3_destination`) | ⚠️ Complex |
| Error handling blocks | 14 try/except | ✅ Comprehensive |
| Type annotations | All function signatures | ✅ Good practice |
| Docstrings | All functions | ✅ Good practice |

---

### 4. Security Debt

| Issue | Severity | Location |
|---|---|---|
| Wildcard `Resource: "*"` for GuardDuty, KMS, Organizations | Low | `enable-guardduty.yaml` IAM policy |
| Account IDs logged (not PII but sensitive) | Low | Multiple `logger.info()` calls |
| IAM Role with `DeletionPolicy: Retain` | Low | May leave orphaned roles |

**Assessment:** Security posture is generally good. Confused deputy protections are implemented. STS AssumeRole is scoped by Organization ID. S3 bucket enforces HTTPS and KMS encryption.

---

### 5. Architectural Debt

| Issue | Severity | Details |
|---|---|---|
| Monolithic single-file Lambda | Low | 605 lines, 13 functions — functional but growing |
| No retry logic | Low | Relies on boto3 defaults |
| Inconsistent error propagation | Low | Delete path may report false SUCCESS |
| Hardcoded fallback regions | Medium | Not configurable |

---

### 6. Testing Debt

| Aspect | Status | Severity |
|---|---|---|
| Unit tests | ❌ None | Medium |
| Integration tests | ❌ None | Medium |
| Test framework | ❌ Not configured | Medium |
| CI/CD pipeline | ❌ None visible | Medium |
| IaC validation | ❌ No cfn-lint/cfn-nag | Low |

---

### 7. Documentation Debt

| Aspect | Status | Assessment |
|---|---|---|
| README | ✅ Comprehensive | Good — covers architecture, pre-requisites, installation |
| Code comments | ✅ Docstrings on all functions | Good |
| Architecture diagram | ✅ Included (PNG/Visio) | Good |
| Inline comments | ⚠️ Minimal | Acceptable for code clarity |
| Changelog | ❌ None | Low — changes documented in README |

---

## Overall Technical Debt Score

| Category | Severity | Weight |
|---|---|---|
| Runtime Currency | ✅ None | — |
| Dependency Management | Medium | High impact |
| Testing | Medium | High impact |
| Code Quality | Low | Medium impact |
| Security | Low | Low impact |
| Architecture | Low | Medium impact |
| Documentation | Low | Low impact |

**Overall Assessment:** Low to Medium technical debt. The project is well-built with current technologies but lacks essential engineering practices (dependency management, testing) that would be expected in a production-grade solution.

---

## Related Documentation

- [Technical Debt Report](../technical-debt-report.md)
- [Outdated Components](../technical-debt/outdated-components.md)
- [Maintenance Burden](../technical-debt/maintenance-burden.md)
- [Remediation Plan](../technical-debt/remediation-plan.md)
- [Security Patterns](security-patterns.md)
- [Code Metrics](code-metrics.md)
