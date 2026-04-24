# Architecture Diagrams

> **Related**: [System Overview](../../architecture/system-overview.md) | [Dependencies](../../architecture/dependencies.md) | [Security Patterns](../../analysis/security-patterns.md)

## 1. System Context Diagram

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         AWS Organization                                │
│                                                                         │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │                    Management Account                            │   │
│  │                    (Control Tower Home Region)                   │   │
│  │                                                                  │   │
│  │  ┌──────────────┐  ┌──────────────┐  ┌───────────────────────┐ │   │
│  │  │ Lambda Func  │  │ EventBridge  │  │ CloudFormation Stack  │ │   │
│  │  │ Enable-GD    │◀─│ Rule         │  │ (via CfCT StackSet)   │ │   │
│  │  │              │◀─│              │  │                        │ │   │
│  │  │  Python 3.9  │  │ CT Lifecycle │  │ Custom Resource ──────┼─┼───┼──▶ Lambda
│  │  │  256MB / 600s│  │ Events       │  │                        │ │   │
│  │  └──────┬───────┘  └──────────────┘  └───────────────────────┘ │   │
│  │         │                                                        │   │
│  │         │ STS AssumeRole                                        │   │
│  └─────────┼────────────────────────────────────────────────────────┘   │
│            │                                                            │
│   ┌────────┼──────────────────────┐                                    │
│   │        ▼                      │                                    │
│   │  ┌──────────────────────┐     │                                    │
│   │  │ GuardDuty Master     │     │                                    │
│   │  │ (Delegated Admin)    │     │                                    │
│   │  │                      │     │                                    │
│   │  │ • KMS Key (CMK)     │     │                                    │
│   │  │ • GD Detector       │     │                                    │
│   │  │ • Publishing Dest   │     │                                    │
│   │  │ • Org Configuration │     │                                    │
│   │  │ • Member Management │     │                                    │
│   │  └──────────────────────┘     │                                    │
│   │  Recommended: Audit/Security  │                                    │
│   │  Account                      │                                    │
│   └───────────────────────────────┘                                    │
│                                                                         │
│   ┌───────────────────────────────┐                                    │
│   │  Log Archive Account          │                                    │
│   │                               │                                    │
│   │  • S3 Bucket (Findings)      │                                    │
│   │  • S3 Access Logging Bucket  │                                    │
│   │  • Bucket Policy (GD + HTTPS)│                                    │
│   │  • SSE-KMS Encryption        │                                    │
│   └───────────────────────────────┘                                    │
│                                                                         │
│   ┌───────────────────────────────┐                                    │
│   │  Member Accounts (N)          │                                    │
│   │                               │                                    │
│   │  • GD Detector (per region)  │                                    │
│   │  • S3 + EKS Protection      │                                    │
│   │  • Auto-enrolled via Org     │                                    │
│   └───────────────────────────────┘                                    │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Integration Patterns

```
                     ┌──────────────────┐
                     │  Control Tower   │
                     │                  │
                     │ • Account Factory│
                     │ • StackSets     │
                     │ • Lifecycle Evts │
                     └────┬──────┬──────┘
                          │      │
              StackSet    │      │  CreateManagedAccount
              Introspection│     │  Event
                          │      │
                     ┌────▼──────▼──────┐
                     │    Lambda        │
                     │    Function      │
                     └──┬───┬───┬───┬──┘
                        │   │   │   │
              ┌─────────┘   │   │   └─────────┐
              │             │   │             │
              ▼             ▼   ▼             ▼
     ┌────────────┐  ┌──────┐ ┌─────┐  ┌──────────┐
     │ GuardDuty  │  │ STS  │ │ S3  │  │   KMS    │
     │ Service    │  │      │ │     │  │          │
     │ • Detectors│  │Assume│ │Bucket│  │ CMK Key  │
     │ • Members  │  │ Role │ │Policy│  │ Rotation │
     │ • Pub Dest │  │      │ │Encr.│  │ Policy   │
     │ • Org Conf │  │      │ │Vers.│  │          │
     └────────────┘  └──────┘ └─────┘  └──────────┘
```

---

## 3. Security Boundaries

```
┌─────────────────────────────────────────────────────────────────┐
│ TRUST BOUNDARY: AWS Organization                                │
│                                                                  │
│  ┌──────────────────────────────────┐                           │
│  │ TRUST ZONE: Management Account   │                           │
│  │ (Highest privilege)              │                           │
│  │                                   │                           │
│  │  Lambda → Organizations APIs     │                           │
│  │  Lambda → CloudFormation APIs    │                           │
│  │  Lambda → GuardDuty Admin APIs   │                           │
│  │  Lambda → STS AssumeRole         │                           │
│  │                                   │                           │
│  │  IAM Condition:                  │                           │
│  │  aws:PrincipalOrgId = {OrgId}   │                           │
│  └─────────────┬────────────────────┘                           │
│                │                                                 │
│       STS AssumeRole                                            │
│       (AWSControlTowerExecution)                                │
│                │                                                 │
│  ┌─────────────▼────────────────────┐                           │
│  │ TRUST ZONE: GuardDuty Master     │                           │
│  │ (Delegated admin privilege)      │                           │
│  │                                   │                           │
│  │  Assumed Role → GuardDuty APIs   │                           │
│  │  Assumed Role → KMS APIs          │                           │
│  │                                   │                           │
│  │  KMS Key Policy:                 │                           │
│  │  root: kms:* (⚠️ broad)         │                           │
│  │  CT Execution: admin actions     │                           │
│  │  GD Service: encrypt/decrypt     │                           │
│  └──────────────────────────────────┘                           │
│                                                                  │
│  ┌──────────────────────────────────┐                           │
│  │ TRUST ZONE: Log Archive Account  │                           │
│  │ (Storage only)                   │                           │
│  │                                   │                           │
│  │  Assumed Role → S3 APIs           │                           │
│  │  Bucket Policy:                   │                           │
│  │  GD Service: read + write        │                           │
│  │  Deny: unencrypted uploads       │                           │
│  │  Deny: non-HTTPS access          │                           │
│  │  Missing: public access block ⚠️ │                           │
│  └──────────────────────────────────┘                           │
│                                                                  │
│  ┌──────────────────────────────────┐                           │
│  │ TRUST ZONE: Member Accounts (N)  │                           │
│  │ (Minimal access — disable only)  │                           │
│  │                                   │                           │
│  │  Assumed Role → list/delete      │                           │
│  │  detectors only                   │                           │
│  └──────────────────────────────────┘                           │
└─────────────────────────────────────────────────────────────────┘
```

---

## 4. Cross-Account Communication Flow

```mermaid
graph TD
    subgraph Management Account
        LF[Lambda Function]
        GD1[GuardDuty<br>Management Detector]
    end

    subgraph GD Master Account
        GD2[GuardDuty<br>Delegated Admin]
        KMS[KMS CMK]
        PD[Publishing<br>Destination]
    end

    subgraph Log Archive Account
        S3[S3 Bucket<br>guardduty-findings]
        AL[Access Logs<br>Bucket]
    end

    subgraph Member Accounts
        GD3[GuardDuty<br>Member Detectors]
    end

    LF -->|STS AssumeRole| GD2
    LF -->|STS AssumeRole| S3
    LF -->|create_detector| GD1
    LF -->|delegate_admin| GD2
    GD2 -->|configure| PD
    PD -->|write findings| S3
    KMS -->|encrypt| S3
    S3 -->|access logs| AL
    GD2 -->|create_members| GD3
    GD3 -->|send findings| PD
```
