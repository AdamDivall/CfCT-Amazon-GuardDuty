# Security Boundaries — CfCT-Amazon-GuardDuty

> See also: [Security Patterns](../../analysis/security-patterns.md)

```mermaid
graph TB
    subgraph "Trust Boundary: AWS Organization"
        subgraph "Management Account"
            subgraph "IAM Boundary"
                Role["LambdaRoleEnableGuardDuty<br/>├── AWSLambdaBasicExecutionRole<br/>├── sts:AssumeRole (OrgId scoped)<br/>├── guardduty:* (13 actions)<br/>├── s3:* (scoped to bucket)<br/>├── kms:* (4 actions)<br/>├── organizations:* (8 actions)<br/>└── cloudformation:ListStackInstances"]
            end
            Lambda["Lambda Function<br/>Runs with Role permissions"]
        end

        subgraph "GuardDuty Master Account"
            subgraph "KMS Boundary"
                KMSKey["KMS Key Policy<br/>├── Root: kms:* (admin)<br/>├── CTExecution: key admin<br/>├── GuardDuty Service: encrypt/decrypt<br/>└── GuardDuty Service: grants<br/>    (kms:GrantIsForAWSResource)"]
            end
            GDAdmin["GuardDuty<br/>Delegated Admin"]
        end

        subgraph "Log Archive Account"
            subgraph "S3 Boundary"
                S3Policy["S3 Bucket Policy<br/>├── Allow: GD GetBucketAcl/List/Location<br/>│   (SourceAccount condition)<br/>├── Allow: GD PutObject<br/>│   (SourceAccount condition)<br/>├── Deny: non-KMS encryption<br/>├── Deny: wrong KMS key<br/>└── Deny: non-HTTPS access"]
            end
            S3Bucket["S3 Bucket<br/>├── KMS Default Encryption<br/>├── Versioning Enabled<br/>└── Access Logging Enabled"]
        end

        subgraph "Member Accounts"
            CTRole["AWSControlTowerExecution<br/>(pre-provisioned by CT)"]
            Detectors["GuardDuty Detectors<br/>6 Protection Features"]
        end
    end

    Lambda -->|"STS AssumeRole<br/>(OrgId condition)"| CTRole
    Lambda -->|"Direct API calls"| GDAdmin
    GDAdmin -->|"Findings"| S3Bucket
    S3Bucket -->|"Encrypted by"| KMSKey

    style Role fill:#ffa,stroke:#333
    style KMSKey fill:#aff,stroke:#333
    style S3Policy fill:#afa,stroke:#333
```

## Security Boundary Summary

| Boundary | Protection Mechanism | Scope |
|---|---|---|
| **IAM Role** | Inline policy with org-scoped STS, service-specific actions | Management Account Lambda |
| **KMS Key Policy** | 4 statements separating admin, operator, service, and grant access | GuardDuty Master Account |
| **S3 Bucket Policy** | Confused deputy protection, HTTPS enforcement, KMS enforcement | Log Archive Account |
| **Organization** | `aws:PrincipalOrgId` condition on STS AssumeRole | Cross-account boundary |
| **Control Tower Role** | `AWSControlTowerExecution` trust policy | Member account access |
