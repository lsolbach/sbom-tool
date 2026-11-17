# Conceptual Model of the SBOM Tool

## Diagram
![Conceptual Model of the SBOM Tool](../sbom-tool/concept-view.png)

## Description
Shows the domain concepts of the SBOM Tool and their relations

## Concepts
| Concept | Description |
|---|---|
| [CPE](../sbom-tool/concept/cpe.md)| Common Platform Enumeration name. Fallback identity when a component has no purl. |
| [CVSS vector](../sbom-tool/concept/cvss.md)| Standardized scoring vector (v2, v3.0/3.1) from which a base score and severity are derived. Only Base metrics count. |
| [Component](../sbom-tool/concept/component.md)| A piece of software listed in an SBOM (application, library, framework, container, file, ...). Scoped to its source document: its id is only meaningful within that SBOM. |
| [Component matcher](../sbom-tool/concept/component-matcher.md)| Selects components in a policy by name, name and version, or purl. |
| [Component type](../sbom-tool/concept/component-type.md)| Kind of a component (application, framework, library, container, operating system, device, file, firmware, other). Selects the license policy that applies; `other` means unknown. |
| [Conflict](../sbom-tool/concept/conflict.md)| A scalar field on which the source documents of a consolidated component disagree; the dropped alternatives are reported, not lost. |
| [Consolidated component](../sbom-tool/concept/consolidated-component.md)| One entry per real-world package, merged from all source documents describing it (matched by purl, else CPE; optionally by name and version for unidentified components). Scalar fields take the first non-blank value; disagreements are kept as conflicts. |
| [Copyright notice](../sbom-tool/concept/copyright.md)| Copyright statement a component carries. Absence is reported as missing copyright. |
| [Copyright report](../sbom-tool/concept/copyright-report.md)| Resolved copyright notices per component and components lacking one. |
| [Exemption](../sbom-tool/concept/exemption.md)| Policy entry accepting a specific vulnerability, with optional justification and expiry date. An expired exemption no longer applies. |
| [External reference](../sbom-tool/concept/external-reference.md)| Typed link from a component to outside material (website, VCS, issue tracker, advisory, distribution, documentation). |
| [Hash](../sbom-tool/concept/hash.md)| Checksum of a component's content, with its algorithm. |
| [Identifier](../sbom-tool/concept/identifier.md)| Handle that names a component: purl, CPE, SPDX id or bom-ref. Purl and CPE identify the real-world package across documents. |
| [License](../sbom-tool/concept/license.md)| License of a component, given by an SPDX id or a free-text name, optionally with text and URL. Compound expressions and LicenseRef ids are not resolved to the SPDX list. |
| [License assertion](../sbom-tool/concept/license-assertion.md)| How a license was established for a component: declared by the supplier, concluded by analysis, or detected from files. |
| [License policy](../sbom-tool/concept/license-policy.md)| Whitelist and blacklist of licenses per component type with a default, plus lists of proprietary and reviewed components. |
| [License report](../sbom-tool/concept/license-report.md)| Licenses in the SBOMs, licenses per component, multi-licensed and unidentified licenses, blacklisted usage. |
| [License status](../sbom-tool/concept/license-status.md)| Policy classification of a license: white (whitelisted), black (blacklisted) or grey (neither, needs manual review). |
| [Origin](../sbom-tool/concept/origin.md)| Pair of a source SBOM and the component id within it that contributed to a consolidated component. Needed to resolve document-scoped vulnerability references. |
| [Package URL (purl)](../sbom-tool/concept/purl.md)| Ecosystem-qualified package identifier (pkg:type/namespace/name@version). Strongest identity signal and the key of external vulnerability lookups. |
| [Policy](../sbom-tool/concept/policy.md)| Configurable rules loaded from a policy file that drive classification and gating. |
| [Policy violation](../sbom-tool/concept/policy-violation.md)| A blacklisted license or a blocked vulnerability. Any violation makes the policy gate fail with a dedicated exit code. |
| [Proprietary component](../sbom-tool/concept/proprietary-component.md)| Component declared closed source by the policy; missing license data is expected, not a gap. |
| [Relationship](../sbom-tool/concept/dependency-relationship.md)| Typed directed link between two components of one SBOM (depends on, contains, build tool, dev/optional dependency, ...). |
| [Report](../sbom-tool/concept/report.md)| Derived, read-only result over the consolidated components, rendered as EDN, JSON or Markdown in a predictable order. |
| [Reviewed component](../sbom-tool/concept/reviewed-component.md)| Component whose ambiguous license a person already accepted. Never overrides a blacklisted license. |
| [SBOM](../sbom-tool/concept/sbom.md)| Software Bill of Materials: a document inventorying the components of a piece of software, their relationships and optionally known vulnerabilities. Always held in the canonical SBOM model, whatever its source format. |
| [SBOM format](../sbom-tool/concept/sbom-format.md)| Serialization standard and version an SBOM was read from (CycloneDX 1.6, SPDX 2.2/2.3). Known only to the adapters; the canonical model records it as metadata. |
| [SBOM metadata](../sbom-tool/concept/sbom-metadata.md)| Document id, source format and version, creation time and creator of an SBOM. |
| [SPDX license list](../sbom-tool/concept/spdx-license-list.md)| Reference list of standard licenses used to resolve names and URLs of license ids. |
| [Severity](../sbom-tool/concept/severity.md)| Ordered qualitative rating of a vulnerability: unknown < low < medium < high < critical. |
| [Supplier](../sbom-tool/concept/supplier.md)| Party that provides or manufactures a component, as stated in the SBOM. |
| [VEX justification](../sbom-tool/concept/vex-justification.md)| Reason a vulnerability is not affected (component not present, code not present or not executed, not adversary-controllable, inline mitigations). |
| [VEX statement](../sbom-tool/concept/vex-statement.md)| Supplier's assertion about whether a vulnerability actually affects a product (matched by purl or CPE), independent of any one SBOM. |
| [VEX status](../sbom-tool/concept/vex-status.md)| affected, under investigation, fixed or not affected. Where statements conflict the most conservative status wins. Not affected and fixed exempt a vulnerability from blocking. |
| [Vulnerability](../sbom-tool/concept/vulnerability.md)| Known weakness identified by an id (CVE, GHSA, OSV, ...) with source, severity, description and the components of its SBOM it affects. Can be embedded in an SBOM or found by lookup. |
| [Vulnerability policy](../sbom-tool/concept/vulnerability-policy.md)| Maximum tolerated severity (the gate) and the vulnerabilities exempted by id. |
| [Vulnerability report](../sbom-tool/concept/vulnerability-report.md)| Vulnerabilities per component with severity, status and VEX entry, summaries and blocked vulnerabilities. |
| [Vulnerability source](../sbom-tool/concept/vulnerability-source.md)| External vulnerability database (deps.dev, GitHub Advisory Database, OSV, NVD) queried by purl on request. |
| [Vulnerability status](../sbom-tool/concept/vulnerability-status.md)| Policy outcome for a vulnerability on a component: ok, blocked, accepted (exempted by policy) or exempted by a VEX statement (not affected, fixed). |

## Generalizations
| From | Name | To | Description |
|---|---|---|---|
| [Package URL (purl)](../sbom-tool/concept/purl.md) | is a | [Identifier](../sbom-tool/concept/identifier.md) |  |
| [Reviewed component](../sbom-tool/concept/reviewed-component.md) | is a | [Component matcher](../sbom-tool/concept/component-matcher.md) |  |
| [Proprietary component](../sbom-tool/concept/proprietary-component.md) | is a | [Component matcher](../sbom-tool/concept/component-matcher.md) |  |
| [Vulnerability policy](../sbom-tool/concept/vulnerability-policy.md) | is a | [Policy](../sbom-tool/concept/policy.md) |  |
| [License policy](../sbom-tool/concept/license-policy.md) | is a | [Policy](../sbom-tool/concept/policy.md) |  |
| [Vulnerability report](../sbom-tool/concept/vulnerability-report.md) | is a | [Report](../sbom-tool/concept/report.md) |  |
| [Copyright report](../sbom-tool/concept/copyright-report.md) | is a | [Report](../sbom-tool/concept/report.md) |  |
| [License report](../sbom-tool/concept/license-report.md) | is a | [Report](../sbom-tool/concept/report.md) |  |
| [CPE](../sbom-tool/concept/cpe.md) | is a | [Identifier](../sbom-tool/concept/identifier.md) |  |

## Features
| From | Name | To | Description |
|---|---|---|---|
| [Component](../sbom-tool/concept/component.md) |  | [Hash](../sbom-tool/concept/hash.md) |  |
| [SBOM](../sbom-tool/concept/sbom.md) |  | [Component](../sbom-tool/concept/component.md) |  |
| [Component](../sbom-tool/concept/component.md) | has | [External reference](../sbom-tool/concept/external-reference.md) |  |
| [VEX statement](../sbom-tool/concept/vex-statement.md) | has | [VEX justification](../sbom-tool/concept/vex-justification.md) |  |
| [Consolidated component](../sbom-tool/concept/consolidated-component.md) | has | [Conflict](../sbom-tool/concept/conflict.md) |  |
| [Component](../sbom-tool/concept/component.md) | has | [License assertion](../sbom-tool/concept/license-assertion.md) |  |
| [Vulnerability policy](../sbom-tool/concept/vulnerability-policy.md) | has | [Exemption](../sbom-tool/concept/exemption.md) |  |
| [SBOM](../sbom-tool/concept/sbom.md) | has | [SBOM metadata](../sbom-tool/concept/sbom-metadata.md) |  |
| [Component](../sbom-tool/concept/component.md) | has | [Identifier](../sbom-tool/concept/identifier.md) |  |
| [Consolidated component](../sbom-tool/concept/consolidated-component.md) | has | [Origin](../sbom-tool/concept/origin.md) |  |
| [SBOM](../sbom-tool/concept/sbom.md) | has | [Relationship](../sbom-tool/concept/dependency-relationship.md) |  |
| [Component](../sbom-tool/concept/component.md) | has | [Copyright notice](../sbom-tool/concept/copyright.md) |  |
| [VEX statement](../sbom-tool/concept/vex-statement.md) | has | [VEX status](../sbom-tool/concept/vex-status.md) |  |
| [SBOM](../sbom-tool/concept/sbom.md) | has | [Vulnerability](../sbom-tool/concept/vulnerability.md) |  |
| [License policy](../sbom-tool/concept/license-policy.md) | has | [Component matcher](../sbom-tool/concept/component-matcher.md) |  |

## Other Relationships
| From | Name | To | Description |
|---|---|---|---|
| [Exemption](../sbom-tool/concept/exemption.md) | accepts | [Vulnerability](../sbom-tool/concept/vulnerability.md) |  |
| [VEX statement](../sbom-tool/concept/vex-statement.md) | addresses (by id or alias) | [Vulnerability](../sbom-tool/concept/vulnerability.md) |  |
| [Vulnerability](../sbom-tool/concept/vulnerability.md) | affects (within its SBOM) | [Component](../sbom-tool/concept/component.md) |  |
| [VEX statement](../sbom-tool/concept/vex-statement.md) | applies to (by purl or CPE) | [Consolidated component](../sbom-tool/concept/consolidated-component.md) |  |
| [License policy](../sbom-tool/concept/license-policy.md) | assigns | [License status](../sbom-tool/concept/license-status.md) |  |
| [Vulnerability policy](../sbom-tool/concept/vulnerability-policy.md) | blocks at or above | [Severity](../sbom-tool/concept/severity.md) |  |
| [License](../sbom-tool/concept/license.md) | classified as, under a license policy | [License status](../sbom-tool/concept/license-status.md) |  |
| [Relationship](../sbom-tool/concept/dependency-relationship.md) | connects | [Component](../sbom-tool/concept/component.md) |  |
| [Report](../sbom-tool/concept/report.md) | covers | [Consolidated component](../sbom-tool/concept/consolidated-component.md) |  |
| [Vulnerability](../sbom-tool/concept/vulnerability.md) | evaluated as, per component | [Vulnerability status](../sbom-tool/concept/vulnerability-status.md) |  |
| [Report](../sbom-tool/concept/report.md) | evaluated under | [Policy](../sbom-tool/concept/policy.md) |  |
| [License policy](../sbom-tool/concept/license-policy.md) | has rules per | [Component type](../sbom-tool/concept/component-type.md) |  |
| [Component](../sbom-tool/concept/component.md) | is of | [Component type](../sbom-tool/concept/component-type.md) |  |
| [Vulnerability](../sbom-tool/concept/vulnerability.md) | is rated | [Severity](../sbom-tool/concept/severity.md) |  |
| [Report](../sbom-tool/concept/report.md) | lists | [Policy violation](../sbom-tool/concept/policy-violation.md) |  |
| [Consolidated component](../sbom-tool/concept/consolidated-component.md) | matched by | [Identifier](../sbom-tool/concept/identifier.md) |  |
| [Consolidated component](../sbom-tool/concept/consolidated-component.md) | merges | [Component](../sbom-tool/concept/component.md) |  |
| [License assertion](../sbom-tool/concept/license-assertion.md) | names | [License](../sbom-tool/concept/license.md) |  |
| [Vulnerability source](../sbom-tool/concept/vulnerability-source.md) | queried with | [Package URL (purl)](../sbom-tool/concept/purl.md) |  |
| [Origin](../sbom-tool/concept/origin.md) | refers to | [SBOM](../sbom-tool/concept/sbom.md) |  |
| [Vulnerability source](../sbom-tool/concept/vulnerability-source.md) | reports, looked up by purl | [Vulnerability](../sbom-tool/concept/vulnerability.md) |  |
| [License](../sbom-tool/concept/license.md) | resolved by | [SPDX license list](../sbom-tool/concept/spdx-license-list.md) |  |
| [SBOM metadata](../sbom-tool/concept/sbom-metadata.md) | states | [SBOM format](../sbom-tool/concept/sbom-format.md) |  |
| [Component](../sbom-tool/concept/component.md) | supplied by | [Supplier](../sbom-tool/concept/supplier.md) |  |
| [CVSS vector](../sbom-tool/concept/cvss.md) | yields | [Severity](../sbom-tool/concept/severity.md) |  |

## Navigation
[List of views in namespace](./views-in-namespace.md)

[List of all Views](../views.md)


(generated by [Overarch](https://github.com/soulspace-org/overarch) with template docs/view.md.cmb)

