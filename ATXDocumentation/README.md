# ATXDocumentation — CfCT Amazon GuardDuty

## 📋 Navigation

Comprehensive analysis documentation for the CfCT Amazon GuardDuty integration codebase.

### Quick Links
- 🎯 [**AWS Transformation Recommendation**](./technical-debt-report.md) — `AWS/python-version-upgrade` recommended
- 📖 [**Project Overview**](./project-overview.md) — Purpose, technology stack, and project summary
- ⚠️ [**Technical Debt Report**](./technical-debt-report.md) — Executive summary with prioritized findings

---

## 📁 Documentation Sections

### 🏗️ Architecture
System design, components, dependencies, and architectural patterns.

| Document | Description |
|---|---|
| [System Overview](./architecture/system-overview.md) | High-level architecture, technology stack, deployment model, account topology |
| [Components](./architecture/components.md) | Lambda function (11 functions), CloudFormation resources (5), interactions |
| [Dependencies](./architecture/dependencies.md) | Internal call graph, external libraries, AWS services, infrastructure dependencies |
| [Patterns](./architecture/patterns.md) | 8 architectural patterns: Custom Resource, multi-account fan-out, delegated admin, etc. |

### 🔄 Behavior *(Early Access)*
Business logic, workflows, decision trees, and error handling.

| Document | Description |
|---|---|
| [Business Logic](./behavior/business-logic.md) | Business rules for all 11 functions |
| [Workflows](./behavior/workflows.md) | 3 application workflows: Enable, Disable, New Account Onboarding |
| [Decision Logic](./behavior/decision-logic.md) | 15 decision points with branching logic |
| [Error Handling](./behavior/error-handling.md) | 13 exception handlers with cfnresponse integration |

### ⚠️ Technical Debt
Prioritized technical debt findings with remediation guidance.

| Document | Description |
|---|---|
| [Technical Debt Report](./technical-debt-report.md) | Root-level executive summary with AWS Transformation Recommendation |
| [Summary](./technical-debt/summary.md) | Consolidated findings by severity |
| [Outdated Components](./technical-debt/outdated-components.md) | Python 3.9 EOL, deprecated APIs, unpinned dependencies |
| [Maintenance Burden](./technical-debt/maintenance-burden.md) | Duplicated logic, broad exceptions, monolithic design |
| [Remediation Plan](./technical-debt/remediation-plan.md) | Phased remediation with specific upgrade paths |

### 📚 Reference
Complete code reference with function signatures, data models, and API catalog.

| Document | Description |
|---|---|
| [Program Structure](./reference/program-structure.md) | File hierarchy, function map, import structure |
| [Interfaces](./reference/interfaces.md) | Function signatures, CloudFormation parameters, environment variables, event schemas |
| [Data Models](./reference/data-models.md) | Account objects, publishing destinations, policy documents, configurations |
| [API Reference](./reference/api-reference.md) | 28 AWS API calls organized by service |

### 📊 Analysis
Code quality metrics, dependency mapping, security analysis, and technical debt assessment.

| Document | Description |
|---|---|
| [Code Metrics](./analysis/code-metrics.md) | LOC, function complexity, CloudFormation metrics, quality indicators |
| [Complexity Analysis](./analysis/complexity-analysis.md) | Cyclomatic complexity, coupling analysis, cohesion assessment |
| [Dependency Analysis](./analysis/dependency-analysis.md) | Internal call graph, external libraries, AWS service dependencies |
| [Security Patterns](./analysis/security-patterns.md) | Security implementations (8 positive) and concerns (7 gaps) |
| [Tech Debt](./analysis/tech-debt.md) | 17 technical debt items with IDs, severity, and code locations |

### 📐 Diagrams
Text-based visual documentation (Mermaid + ASCII).

| Document | Description |
|---|---|
| [Structural Diagrams](./diagrams/structural/component-diagrams.md) | Component diagram, module diagram, package dependency graph |
| [Behavioral Diagrams](./diagrams/behavioral/sequence-diagrams.md) | Sequence diagrams (enable/disable/new account), activity diagram, data flow |
| [Architecture Diagrams](./diagrams/architecture/system-context.md) | System context, integration patterns, security boundaries, cross-account flow |

### 🚀 Migration
Migration planning, test specifications, and validation criteria.

| Document | Description |
|---|---|
| [Component Order](./migration/component-order.md) | 4-phase migration order: Template → Code → Config → Dependencies |
| [Test Specifications](./migration/test-specifications.md) | 5 test suites with 20+ test cases |
| [Validation Criteria](./migration/validation-criteria.md) | Mandatory and post-migration validation with rollback triggers |

### 🔒 Specialized
Security-focused documentation for IAM, KMS, S3, and EventBridge patterns.

| Document | Description |
|---|---|
| [Security Policies](./specialized/security-policies.md) | IAM policy patterns, KMS key policies, S3 bucket policies, EventBridge patterns |

---

## Cross-Reference Index

| Topic | Primary Document | Related Documents |
|---|---|---|
| Python runtime | [Outdated Components](./technical-debt/outdated-components.md) | [System Overview](./architecture/system-overview.md), [Tech Debt Report](./technical-debt-report.md) |
| GuardDuty API | [API Reference](./reference/api-reference.md) | [Business Logic](./behavior/business-logic.md), [Outdated Components](./technical-debt/outdated-components.md) |
| Dependencies | [Dependencies](./architecture/dependencies.md) | [Dependency Analysis](./analysis/dependency-analysis.md) |
| Security | [Security Patterns](./analysis/security-patterns.md) | [Security Policies](./specialized/security-policies.md), [Error Handling](./behavior/error-handling.md) |
| Workflows | [Workflows](./behavior/workflows.md) | [Decision Logic](./behavior/decision-logic.md), [Behavioral Diagrams](./diagrams/behavioral/sequence-diagrams.md) |
| Tech Debt | [Technical Debt Report](./technical-debt-report.md) | [Tech Debt (Analysis)](./analysis/tech-debt.md), [Remediation Plan](./technical-debt/remediation-plan.md) |
| Migration | [Component Order](./migration/component-order.md) | [Remediation Plan](./technical-debt/remediation-plan.md), [Test Specifications](./migration/test-specifications.md) |
