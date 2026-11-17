# Glossary of the SBOM Tool
[C](#c) [E](#e) [H](#h) [I](#i) [L](#l) [O](#o) [P](#p) [R](#r) [S](#s) [V](#v) 

## C

### [CPE](../sbom-tool/concept/cpe.md) (Concept)
Common Platform Enumeration name. Fallback identity when a component has no purl.

### [CVSS vector](../sbom-tool/concept/cvss.md) (Concept)
Standardized scoring vector (v2, v3.0/3.1) from which a base score and severity are derived. Only Base metrics count.

### [Component](../sbom-tool/concept/component.md) (Concept)
A piece of software listed in an SBOM (application, library, framework, container, file, ...). Scoped to its source document: its id is only meaningful within that SBOM.

### [Component matcher](../sbom-tool/concept/component-matcher.md) (Concept)
Selects components in a policy by name, name and version, or purl.

### [Component type](../sbom-tool/concept/component-type.md) (Concept)
Kind of a component (application, framework, library, container, operating system, device, file, firmware, other). Selects the license policy that applies; `other` means unknown.

### [Conflict](../sbom-tool/concept/conflict.md) (Concept)
A scalar field on which the source documents of a consolidated component disagree; the dropped alternatives are reported, not lost.

### [Consolidated component](../sbom-tool/concept/consolidated-component.md) (Concept)
One entry per real-world package, merged from all source documents describing it (matched by purl, else CPE; optionally by name and version for unidentified components). Scalar fields take the first non-blank value; disagreements are kept as conflicts.

### [Copyright notice](../sbom-tool/concept/copyright.md) (Concept)
Copyright statement a component carries. Absence is reported as missing copyright.

### [Copyright report](../sbom-tool/concept/copyright-report.md) (Concept)
Resolved copyright notices per component and components lacking one.

## E

### [Exemption](../sbom-tool/concept/exemption.md) (Concept)
Policy entry accepting a specific vulnerability, with optional justification and expiry date. An expired exemption no longer applies.

### [External reference](../sbom-tool/concept/external-reference.md) (Concept)
Typed link from a component to outside material (website, VCS, issue tracker, advisory, distribution, documentation).

## H

### [Hash](../sbom-tool/concept/hash.md) (Concept)
Checksum of a component's content, with its algorithm.

## I

### [Identifier](../sbom-tool/concept/identifier.md) (Concept)
Handle that names a component: purl, CPE, SPDX id or bom-ref. Purl and CPE identify the real-world package across documents.

## L

### [License](../sbom-tool/concept/license.md) (Concept)
License of a component, given by an SPDX id or a free-text name, optionally with text and URL. Compound expressions and LicenseRef ids are not resolved to the SPDX list.

### [License assertion](../sbom-tool/concept/license-assertion.md) (Concept)
How a license was established for a component: declared by the supplier, concluded by analysis, or detected from files.

### [License policy](../sbom-tool/concept/license-policy.md) (Concept)
Whitelist and blacklist of licenses per component type with a default, plus lists of proprietary and reviewed components.

### [License report](../sbom-tool/concept/license-report.md) (Concept)
Licenses in the SBOMs, licenses per component, multi-licensed and unidentified licenses, blacklisted usage.

### [License status](../sbom-tool/concept/license-status.md) (Concept)
Policy classification of a license: white (whitelisted), black (blacklisted) or grey (neither, needs manual review).

## O

### [Origin](../sbom-tool/concept/origin.md) (Concept)
Pair of a source SBOM and the component id within it that contributed to a consolidated component. Needed to resolve document-scoped vulnerability references.

## P

### [Package URL (purl)](../sbom-tool/concept/purl.md) (Concept)
Ecosystem-qualified package identifier (pkg:type/namespace/name@version). Strongest identity signal and the key of external vulnerability lookups.

### [Policy](../sbom-tool/concept/policy.md) (Concept)
Configurable rules loaded from a policy file that drive classification and gating.

### [Policy violation](../sbom-tool/concept/policy-violation.md) (Concept)
A blacklisted license or a blocked vulnerability. Any violation makes the policy gate fail with a dedicated exit code.

### [Proprietary component](../sbom-tool/concept/proprietary-component.md) (Concept)
Component declared closed source by the policy; missing license data is expected, not a gap.

## R

### [Relationship](../sbom-tool/concept/dependency-relationship.md) (Concept)
Typed directed link between two components of one SBOM (depends on, contains, build tool, dev/optional dependency, ...).

### [Report](../sbom-tool/concept/report.md) (Concept)
Derived, read-only result over the consolidated components, rendered as EDN, JSON or Markdown in a predictable order.

### [Reviewed component](../sbom-tool/concept/reviewed-component.md) (Concept)
Component whose ambiguous license a person already accepted. Never overrides a blacklisted license.

## S

### [SBOM](../sbom-tool/concept/sbom.md) (Concept)
Software Bill of Materials: a document inventorying the components of a piece of software, their relationships and optionally known vulnerabilities. Always held in the canonical SBOM model, whatever its source format.

### [SBOM format](../sbom-tool/concept/sbom-format.md) (Concept)
Serialization standard and version an SBOM was read from (CycloneDX 1.6, SPDX 2.2/2.3). Known only to the adapters; the canonical model records it as metadata.

### [SBOM metadata](../sbom-tool/concept/sbom-metadata.md) (Concept)
Document id, source format and version, creation time and creator of an SBOM.

### [SPDX license list](../sbom-tool/concept/spdx-license-list.md) (Concept)
Reference list of standard licenses used to resolve names and URLs of license ids.

### [Severity](../sbom-tool/concept/severity.md) (Concept)
Ordered qualitative rating of a vulnerability: unknown < low < medium < high < critical.

### [Supplier](../sbom-tool/concept/supplier.md) (Concept)
Party that provides or manufactures a component, as stated in the SBOM.

## V

### [VEX justification](../sbom-tool/concept/vex-justification.md) (Concept)
Reason a vulnerability is not affected (component not present, code not present or not executed, not adversary-controllable, inline mitigations).

### [VEX statement](../sbom-tool/concept/vex-statement.md) (Concept)
Supplier's assertion about whether a vulnerability actually affects a product (matched by purl or CPE), independent of any one SBOM.

### [VEX status](../sbom-tool/concept/vex-status.md) (Concept)
affected, under investigation, fixed or not affected. Where statements conflict the most conservative status wins. Not affected and fixed exempt a vulnerability from blocking.

### [Vulnerability](../sbom-tool/concept/vulnerability.md) (Concept)
Known weakness identified by an id (CVE, GHSA, OSV, ...) with source, severity, description and the components of its SBOM it affects. Can be embedded in an SBOM or found by lookup.

### [Vulnerability policy](../sbom-tool/concept/vulnerability-policy.md) (Concept)
Maximum tolerated severity (the gate) and the vulnerabilities exempted by id.

### [Vulnerability report](../sbom-tool/concept/vulnerability-report.md) (Concept)
Vulnerabilities per component with severity, status and VEX entry, summaries and blocked vulnerabilities.

### [Vulnerability source](../sbom-tool/concept/vulnerability-source.md) (Concept)
External vulnerability database (deps.dev, GitHub Advisory Database, OSV, NVD) queried by purl on request.

### [Vulnerability status](../sbom-tool/concept/vulnerability-status.md) (Concept)
Policy outcome for a vulnerability on a component: ok, blocked, accepted (exempted by policy) or exempted by a VEX statement (not affected, fixed).




(generated by [Overarch](https://github.com/soulspace-org/overarch) with template views/glossary-view.md.cmb)