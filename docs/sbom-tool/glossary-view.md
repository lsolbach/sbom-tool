# Glossary of the SBOM Tool
[C](#c) [E](#e) [H](#h) [I](#i) [L](#l) [M](#m) [O](#o) [P](#p) [R](#r) [S](#s) [U](#u) [V](#v) 

## C

### [CPE](../sbom-tool/concept/cpe.md) (Concept)
Common Platform Enumeration name. Fallback identity when a component has no purl.

### [CVSS vector](../sbom-tool/concept/cvss.md) (Concept)
Standardized scoring vector (v2, v3.0/3.1) from which a base score and severity are derived. Only Base metrics count.

### [Component](../sbom-tool/concept/component.md) (Concept)
A piece of software listed in an SBOM (application, library, framework, container, file, ...). Scoped to its source document: its id is only meaningful within that SBOM.

### [Component id](../sbom-tool/concept/component-id.md) (Concept)
Id of a component within its own SBOM (SBOM id, SPDX id or bom-ref). Only meaningful inside that document; vulnerabilities reference components by it.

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
Global handle that names the real-world package behind a component: purl or CPE. Not to be confused with the document-scoped component id.

## L

### [License](../sbom-tool/concept/license.md) (Concept)
License of a component, given by an SPDX id or a free-text name, optionally with text and URL.

### [License assertion](../sbom-tool/concept/license-assertion.md) (Concept)
How a license was established for a component: declared by the supplier, concluded by analysis, or detected from files.

### [License policy](../sbom-tool/concept/license-policy.md) (Concept)
Whitelist and blacklist of licenses per component type with a default, plus lists of proprietary and reviewed components.

### [License report](../sbom-tool/concept/license-report.md) (Concept)
Licenses in the SBOMs, licenses per component, multi-licensed and unidentified licenses, blacklisted usage.

### [License status](../sbom-tool/concept/license-status.md) (Concept)
Classification of a component's license entry: white (whitelisted, wins over the blacklist), black (blacklisted), grey (neither, needs manual review), proprietary (no license, component declared proprietary), no license (none declared, not proprietary) or reviewed (grey or no license, resolved by a manual review). A review never changes white, black or proprietary.

## M

### [Manufacturer](../sbom-tool/concept/manufacturer.md) (Concept)
Party that built a component, as stated in the SBOM. Can differ from its supplier.

## O

### [Origin](../sbom-tool/concept/origin.md) (Concept)
Pair of a source SBOM and the component id within it that contributed to a consolidated component. Needed to resolve document-scoped vulnerability references.

## P

### [Package URL (purl)](../sbom-tool/concept/purl.md) (Concept)
Ecosystem-qualified package identifier (pkg:type/namespace/name@version). Strongest identity signal and the key of external vulnerability lookups.

### [Policy](../sbom-tool/concept/policy.md) (Concept)
Configurable rules loaded from a policy file that drive classification and gating.

### [Policy gate](../sbom-tool/concept/policy-gate.md) (Concept)
Check that fails the run with a dedicated exit code when any policy violation exists, so a pipeline can block on non-compliant components.

### [Policy violation](../sbom-tool/concept/policy-violation.md) (Concept)
A blacklisted license or a blocked vulnerability finding.

### [Proprietary component](../sbom-tool/concept/proprietary-component.md) (Concept)
Consolidated component that the license policy designates as closed source; missing license data is expected, not a gap.

## R

### [Relationship](../sbom-tool/concept/dependency-relationship.md) (Concept)
Typed directed link between two components of one SBOM (depends on, contains, build tool, dev/optional dependency, ...).

### [Report](../sbom-tool/concept/report.md) (Concept)
Derived, read-only result over the consolidated components, rendered as EDN, JSON or Markdown in a predictable order.

### [Report format](../sbom-tool/concept/report-format.md) (Concept)
Output format a report is rendered in: EDN, JSON or Markdown.

### [Reviewed component](../sbom-tool/concept/reviewed-component.md) (Concept)
Consolidated component that the license policy designates as manually reviewed: its ambiguous license was accepted by a person. Never overrides a blacklisted license.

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
Party that provides a component, as stated in the SBOM.

## U

### [Unresolved license](../sbom-tool/concept/unresolved-license.md) (Concept)
License that cannot be resolved to a standard SPDX id: a free-text name, a compound expression or a custom LicenseRef id. Reported as an unidentified license, keeping its URL when it has one.

## V

### [VEX justification](../sbom-tool/concept/vex-justification.md) (Concept)
Reason a vulnerability is not affected (component not present, code not present or not executed, not adversary-controllable, inline mitigations).

### [VEX statement](../sbom-tool/concept/vex-statement.md) (Concept)
Supplier's assertion about whether a vulnerability actually affects a product (matched by purl or CPE), independent of any one SBOM.

### [VEX status](../sbom-tool/concept/vex-status.md) (Concept)
affected, under investigation, fixed or not affected. Where statements conflict the most conservative status wins. Not affected and fixed exempt a vulnerability from blocking.

### [Vulnerability](../sbom-tool/concept/vulnerability.md) (Concept)
Known weakness identified by an id (CVE, GHSA, OSV, ...) with issuer, severity, description and the components of its SBOM it affects. Can be embedded in an SBOM or found by lookup. Carries no policy status itself: that belongs to a finding.

### [Vulnerability database](../sbom-tool/concept/vulnerability-database.md) (Concept)
External vulnerability database queried by purl on request: deps.dev, GitHub Advisory Database and OSV (implemented); NVD (proposed, see dev/plans/nvd-vulnerability-adapter.md).

### [Vulnerability finding](../sbom-tool/concept/vulnerability-finding.md) (Concept)
Occurrence of one vulnerability on one consolidated component, as listed in a vulnerability report. Carries the policy status and, when a VEX statement matches, the VEX entry.

### [Vulnerability issuer](../sbom-tool/concept/vulnerability-issuer.md) (Concept)
Party that published a vulnerability record (name and URL), as stated on the vulnerability. Distinct from the vulnerability database it may have been looked up in.

### [Vulnerability policy](../sbom-tool/concept/vulnerability-policy.md) (Concept)
Maximum tolerated severity (the gate) and the vulnerabilities exempted by id.

### [Vulnerability report](../sbom-tool/concept/vulnerability-report.md) (Concept)
Vulnerabilities per component with severity, status and VEX entry, summaries and blocked vulnerabilities.

### [Vulnerability status](../sbom-tool/concept/vulnerability-status.md) (Concept)
Outcome for a finding: ok, blocked, accepted (exempted by the vulnerability policy) or, when a VEX statement exempts it, not affected or fixed.




(generated by [Overarch](https://github.com/soulspace-org/overarch) with template views/glossary-view.md.cmb)