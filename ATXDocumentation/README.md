# 📚 CfCT-Amazon-GuardDuty — Documentation

## Comprehensive Codebase Analysis

This documentation provides a complete, navigable analysis of the **CfCT-Amazon-GuardDuty** project — an automated solution for enabling Amazon GuardDuty across all accounts in an AWS Organization via Customizations for Control Tower.

---

## 🔗 Quick Links

| Document | Description |
|---|---|
| **[🎯 Technical Debt Report](technical-debt-report.md)** | AWS transformation recommendations and prioritized technical debt findings |
| **[📋 Project Overview](project-overview.md)** | Complete project inventory, technologies, and design decisions |

---

## 📑 Table of Contents

### Overview
- [Project Overview](project-overview.md) — Technology stack, file inventory, design decisions
- [Technical Debt Report](technical-debt-report.md) — AWS recommendations, executive summary, prioritized findings

### 🏗️ Architecture
- [System Overview](architecture/system-overview.md) — High-level architecture, deployment model, system context
- [Components](architecture/components.md) — All system components, responsibilities, and interactions
- [Dependencies](architecture/dependencies.md) — Internal/external dependency mappings, cross-account dependencies
- [Patterns](architecture/patterns.md) — Design patterns and anti-patterns identified

### 🔄 Behavior
- [Business Logic](behavior/business-logic.md) — All business rules for every major function
- [Workflows](behavior/workflows.md) — Enable, disable, and new account enrollment workflows
- [Decision Logic](behavior/decision-logic.md) — All branching/decision points in application code
- [Error Handling](behavior/error-handling.md) — Exception patterns, graceful degradation, recovery

### ⚠️ Technical Debt
- [Summary](technical-debt/summary.md) — Overview of all technical debt findings
- [Outdated Components](technical-debt/outdated-components.md) — Component status and version analysis
- [Maintenance Burden](technical-debt/maintenance-burden.md) — Areas requiring significant maintenance attention
- [Remediation Plan](technical-debt/remediation-plan.md) — Prioritized action items with specific recommendations

### 📖 Reference
- [Program Structure](reference/program-structure.md) — Complete structural hierarchy with function signatures
- [Interfaces](reference/interfaces.md) — Lambda handler, CloudFormation, EventBridge, and SDK interfaces
- [Data Models](reference/data-models.md) — Type definitions, policies, and configuration structures
- [API Reference](reference/api-reference.md) — All callable services, endpoints, and AWS API operations
- [Modules](reference/modules.md) — Module organization and import structure

### 📊 Analysis
- [Code Metrics](analysis/code-metrics.md) — Lines of code, function counts, quality indicators
- [Complexity Analysis](analysis/complexity-analysis.md) — Function-level complexity, hotspots, nesting depth
- [Dependency Analysis](analysis/dependency-analysis.md) — Import graphs, SDK client map, resource dependency graph
- [Security Patterns](analysis/security-patterns.md) — IAM, KMS, S3, cross-account security analysis
- [Tech Debt](analysis/tech-debt.md) — Comprehensive technical debt assessment

### 📐 Diagrams
#### Structural
- [Component Diagram](diagrams/structural/component-diagram.md) — System component relationships
- [Function Dependency Graph](diagrams/structural/function-dependency-graph.md) — Function call graph
- [CloudFormation Resource Diagram](diagrams/structural/cloudformation-resource-diagram.md) — CFN resource relationships

#### Behavioral
- [Enable Workflow Sequence](diagrams/behavioral/enable-workflow-sequence.md) — GuardDuty enable sequence diagram
- [Disable Workflow Sequence](diagrams/behavioral/disable-workflow-sequence.md) — GuardDuty disable sequence diagram
- [New Account Workflow](diagrams/behavioral/new-account-workflow.md) — EventBridge enrollment sequence
- [Error Handling Flow](diagrams/behavioral/error-handling-flow.md) — Error handling activity diagram

#### Architecture
- [System Context](diagrams/architecture/system-context.md) — System context and boundaries
- [Cross-Account Access](diagrams/architecture/cross-account-access.md) — STS AssumeRole patterns
- [Security Boundaries](diagrams/architecture/security-boundaries.md) — IAM, KMS, S3 security boundaries

### 🚀 Migration
- [Component Order](migration/component-order.md) — Dependency-based migration ordering
- [Test Specifications](migration/test-specifications.md) — Unit test, integration test, and edge case specs
- [Validation Criteria](migration/validation-criteria.md) — Functional and non-functional validation criteria

### 🔧 Specialized
- [Infrastructure Deployment](specialized/infrastructure-deployment.md) — CfCT deployment configuration and Control Tower integration
- [AWS Service Patterns](specialized/aws-service-patterns.md) — Multi-account orchestration patterns

---

## 🔍 Component Index

### Python Functions (`lambda/index.py`)

| Function | Line | Documentation |
|---|---|---|
| `get_partition()` | 19 | [Program Structure](reference/program-structure.md) · [API Reference](reference/api-reference.md) |
| `_enable_guardduty_workflow()` | 25 | [Workflows](behavior/workflows.md) · [API Reference](reference/api-reference.md) |
| `lambda_handler()` | 43 | [Workflows](behavior/workflows.md) · [Interfaces](reference/interfaces.md) |
| `get_control_tower_regions()` | 86 | [Business Logic](behavior/business-logic.md) · [Decision Logic](behavior/decision-logic.md) |
| `assume_role()` | 103 | [API Reference](reference/api-reference.md) · [Cross-Account Access](diagrams/architecture/cross-account-access.md) |
| `get_all_accounts()` | 121 | [Business Logic](behavior/business-logic.md) · [API Reference](reference/api-reference.md) |
| `create_s3_destination()` | 134 | [Business Logic](behavior/business-logic.md) · [Security Patterns](analysis/security-patterns.md) |
| `create_kms_key()` | 262 | [Business Logic](behavior/business-logic.md) · [Security Patterns](analysis/security-patterns.md) |
| `enable_guardduty_master()` | 327 | [Business Logic](behavior/business-logic.md) · [Decision Logic](behavior/decision-logic.md) |
| `enable_guardduty_member()` | 376 | [Business Logic](behavior/business-logic.md) · [Complexity Analysis](analysis/complexity-analysis.md) |
| `chunks()` | 458 | [API Reference](reference/api-reference.md) · [Test Specifications](migration/test-specifications.md) |
| `disable_guardduty_master()` | 463 | [Error Handling](behavior/error-handling.md) · [API Reference](reference/api-reference.md) |
| `disable_guardduty_member()` | 477 | [Workflows](behavior/workflows.md) · [Error Handling](behavior/error-handling.md) |

### CloudFormation Resources (`enable-guardduty.yaml`)

| Resource | Type | Documentation |
|---|---|---|
| `CustomResourceEnableGuardDuty` | `Custom::EnableGuardDuty` | [Components](architecture/components.md) · [API Reference](reference/api-reference.md) |
| `LambdaEnableGuardDuty` | `AWS::Lambda::Function` | [Components](architecture/components.md) · [Program Structure](reference/program-structure.md) |
| `LambdaRoleEnableGuardDuty` | `AWS::IAM::Role` | [Components](architecture/components.md) · [Security Patterns](analysis/security-patterns.md) |
| `LambdaLogGroup` | `AWS::Logs::LogGroup` | [Components](architecture/components.md) |
| `LifeCycleRuleGuardDuty` | `AWS::Events::Rule` | [Components](architecture/components.md) · [Workflows](behavior/workflows.md) |
| `PermissionForCTEventToInvokeLambda` | `AWS::Lambda::Permission` | [Components](architecture/components.md) |

---

## Source Code References

| File | Path | Lines | Primary Documentation |
|---|---|---|---|
| Lambda Function | `lambda/index.py` | 605 | [Program Structure](reference/program-structure.md) |
| CloudFormation Template | `enable-guardduty.yaml` | 174 | [Components](architecture/components.md) |
| Parameters File | `enable-guardduty.json` | 25 | [Modules](reference/modules.md) |
| Project README | `readme.md` | 96 | [Project Overview](project-overview.md) |
