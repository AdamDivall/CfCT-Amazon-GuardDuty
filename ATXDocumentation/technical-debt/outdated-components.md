# Outdated Components Analysis

> **Related**: [Technical Debt Report (Root)](../technical-debt-report.md) | [Summary](./summary.md) | [Maintenance Burden](./maintenance-burden.md) | [Remediation Plan](./remediation-plan.md)

## 1. Python 3.9 Runtime — **High Severity**

### Current State
- **Source**: `enable-guardduty.yaml`, line `Runtime: python3.9`
- **Status**: Python 3.9 reached end-of-life in October 2025. AWS Lambda is deprecating the Python 3.9 runtime.
- **Impact**: No further security patches from CPython. AWS Lambda will eventually disable the ability to create/update functions using this runtime.

### Details
The CloudFormation template specifies `python3.9` as the Lambda runtime. This version:
- No longer receives security updates from the Python Software Foundation
- Is on the AWS Lambda deprecation path
- Lacks performance improvements available in Python 3.12+ (faster startup, improved error messages, structural pattern matching)

### Upgrade Path
- **Target**: Python 3.12 or Python 3.13
- **Compatibility**: The codebase uses standard library modules (`json`, `os`) and `boto3`/`cfnresponse`, all of which are compatible with Python 3.12+
- **Effort**: Low — No breaking changes expected for this codebase
- **Recommended Transformation**: `AWS/python-version-upgrade`

---

## 2. Deprecated GuardDuty API Parameters — **High Severity**

### Current State
- **Source**: `lambda/index.py`, `enable_guardduty_member()` function
- **Affected Calls**:
  - `update_detector()` with `DataSources` parameter (line ~275)
  - `update_organization_configuration()` with `DataSources` parameter (line ~285)
  - `update_member_detectors()` with `DataSources` parameter (line ~320)
- **Status**: The `DataSources` parameter has been deprecated by AWS GuardDuty API in favor of the `Features` parameter.

### Details
The current code uses:
```python
delegated_admin_client.update_detector(
    DetectorId=detector_id,
    DataSources={
        'S3Logs': {'Enable': True},
        'Kubernetes': {'AuditLogs': {'Enable': True}}
    }
)
```

Should be migrated to:
```python
delegated_admin_client.update_detector(
    DetectorId=detector_id,
    Features=[
        {'Name': 'S3_DATA_EVENTS', 'Status': 'ENABLED'},
        {'Name': 'EKS_AUDIT_LOGS', 'Status': 'ENABLED'}
    ]
)
```

### Impact
- AWS may remove `DataSources` support in future API versions
- Newer GuardDuty features (Runtime Monitoring, Malware Protection, RDS Login Events) are only configurable via `Features`
- Missing coverage for newer protection capabilities

### Upgrade Path
- Replace all `DataSources` usage with `Features` parameter
- Add additional feature enablement for newer GuardDuty capabilities
- **Effort**: Low — Straightforward parameter replacement

---

## 3. boto3 SDK — Not Version Pinned — **Medium Severity**

### Current State
- **Source**: `lambda/index.py`, line 1 (`import boto3`)
- **Status**: No `requirements.txt`, `Pipfile`, or version constraints exist in the project. The Lambda function relies on the AWS Lambda runtime-bundled version of boto3.

### Details
- The bundled boto3 version lags behind the latest release
- No explicit dependency management file exists
- Feature availability depends entirely on the Lambda runtime's bundled version

### Impact
- Cannot leverage latest boto3 features or bug fixes
- Unpredictable behavior as AWS updates the bundled version
- No reproducible builds

### Upgrade Path
- Create a `requirements.txt` with pinned boto3 version
- Package boto3 with the Lambda deployment package or use a Lambda Layer
- **Effort**: Low

---

## 4. cfnresponse Module — **Medium Severity**

### Current State
- **Source**: `lambda/index.py`, line 4 (`import cfnresponse`)
- **Status**: `cfnresponse` is a utility module provided by AWS for CloudFormation Custom Resources. It has limited functionality and is not independently versioned.

### Details
- Limited error handling capabilities
- No timeout management
- No structured logging support
- No retry logic for sending responses to CloudFormation

### Impact
- If the response fails to send, CloudFormation stacks will hang until timeout
- Limited error context in CloudFormation events

### Upgrade Path
- Consider migrating to `crhelper` (CloudFormation Resource Helper) for better lifecycle management
- Alternatively, implement custom HTTP response logic with retries
- **Effort**: Moderate

---

## 5. CloudFormation Template Capabilities — **Low Severity**

### Current State
- **Source**: `enable-guardduty.yaml`
- **Template Version**: `AWSTemplateFormatVersion: 2010-09-09`

### Details
- Uses `x86_64` architecture; could benefit from `arm64` (Graviton) for cost savings
- No use of CloudFormation Transforms or Macros
- No Stack Policy defined
- Template format is stable and does not require update

### Impact
- Missed cost optimization opportunity with Graviton
- No structural concerns with the template format version

### Upgrade Path
- Consider switching Lambda architecture to `arm64` for cost optimization
- **Effort**: Low — single line change in the template
