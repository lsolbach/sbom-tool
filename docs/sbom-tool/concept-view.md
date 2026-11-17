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
| [Component id](../sbom-tool/concept/component-id.md)| Id of a component within its own SBOM (SBOM id, SPDX id or bom-ref). Only meaningful inside that document; vulnerabilities reference components by it. |
| [Component matcher](../sbom-tool/concept/component-matcher.md)| Selects components in a policy by name, name and version, or purl. |
| [Component type](../sbom-tool/concept/component-type.md)| Kind of a component (application, framework, library, container, operating system, device, file, firmware, other). Selects the license policy that applies; `other` means unknown. |
| [Conflict](../sbom-tool/concept/conflict.md)| A scalar field on which the source documents of a consolidated component disagree; the dropped alternatives are reported, not lost. |
| [Consolidated component](../sbom-tool/concept/consolidated-component.md)| One entry per real-world package, merged from all source documents describing it (matched by purl, else CPE; optionally by name and version for unidentified components). Scalar fields take the first non-blank value; disagreements are kept as conflicts. |
| [Copyright notice](../sbom-tool/concept/copyright.md)| Copyright statement a component carries. Absence is reported as missing copyright. |
| [Copyright report](../sbom-tool/concept/copyright-report.md)| Resolved copyright notices per component and components lacking one. |
| [Exemption](../sbom-tool/concept/exemption.md)| Policy entry accepting a specific vulnerability, with optional justification and expiry date. An expired exemption no longer applies. |
| [External reference](../sbom-tool/concept/external-reference.md)| Typed link from a component to outside material (website, VCS, issue tracker, advisory, distribution, documentation). |
| [Hash](../sbom-tool/concept/hash.md)| Checksum of a component's content, with its algorithm. |
| [Identifier](../sbom-tool/concept/identifier.md)| Global handle that names the real-world package behind a component: purl or CPE. Not to be confused with the document-scoped component id. |
| [License](../sbom-tool/concept/license.md)| License of a component, given by an SPDX id or a free-text name, optionally with text and URL. |
| [License assertion](../sbom-tool/concept/license-assertion.md)| How a license was established for a component: declared by the supplier, concluded by analysis, or detected from files. |
| [License policy](../sbom-tool/concept/license-policy.md)| Whitelist and blacklist of licenses per component type with a default, plus lists of proprietary and reviewed components. |
| [License report](../sbom-tool/concept/license-report.md)| Licenses in the SBOMs, licenses per component, multi-licensed and unidentified licenses, blacklisted usage. |
| [License status](../sbom-tool/concept/license-status.md)| Classification of a component's license entry: white (whitelisted, wins over the blacklist), black (blacklisted), grey (neither, needs manual review), proprietary (no license, component declared proprietary), no license (none declared, not proprietary) or reviewed (grey or no license, resolved by a manual review). A review never changes white, black or proprietary. |
| [Manufacturer](../sbom-tool/concept/manufacturer.md)| Party that built a component, as stated in the SBOM. Can differ from its supplier. |
| [Origin](../sbom-tool/concept/origin.md)| Pair of a source SBOM and the component id within it that contributed to a consolidated component. Needed to resolve document-scoped vulnerability references. |
| [Package URL (purl)](../sbom-tool/concept/purl.md)| Ecosystem-qualified package identifier (pkg:type/namespace/name@version). Strongest identity signal and the key of external vulnerability lookups. |
| [Policy](../sbom-tool/concept/policy.md)| Configurable rules loaded from a policy file that drive classification and gating. |
| [Policy gate](../sbom-tool/concept/policy-gate.md)| Check that fails the run with a dedicated exit code when any policy violation exists, so a pipeline can block on non-compliant components. |
| [Policy violation](../sbom-tool/concept/policy-violation.md)| A blacklisted license or a blocked vulnerability finding. |
| [Proprietary component](../sbom-tool/concept/proprietary-component.md)| Consolidated component that the license policy designates as closed source; missing license data is expected, not a gap. |
| [Relationship](../sbom-tool/concept/dependency-relationship.md)| Typed directed link between two components of one SBOM (depends on, contains, build tool, dev/optional dependency, ...). |
| [Report](../sbom-tool/concept/report.md)| Derived, read-only result over the consolidated components, rendered as EDN, JSON or Markdown in a predictable order. |
| [Report format](../sbom-tool/concept/report-format.md)| Output format a report is rendered in: EDN, JSON or Markdown. |
| [Reviewed component](../sbom-tool/concept/reviewed-component.md)| Consolidated component that the license policy designates as manually reviewed: its ambiguous license was accepted by a person. Never overrides a blacklisted license. |
| [SBOM](../sbom-tool/concept/sbom.md)| Software Bill of Materials: a document inventorying the components of a piece of software, their relationships and optionally known vulnerabilities. Always held in the canonical SBOM model, whatever its source format. |
| [SBOM format](../sbom-tool/concept/sbom-format.md)| Serialization standard and version an SBOM was read from (CycloneDX 1.6, SPDX 2.2/2.3). Known only to the adapters; the canonical model records it as metadata. |
| [SBOM metadata](../sbom-tool/concept/sbom-metadata.md)| Document id, source format and version, creation time and creator of an SBOM. |
| [SPDX license list](../sbom-tool/concept/spdx-license-list.md)| Reference list of standard licenses used to resolve names and URLs of license ids. |
| [Severity](../sbom-tool/concept/severity.md)| Ordered qualitative rating of a vulnerability: unknown < low < medium < high < critical. |
| [Supplier](../sbom-tool/concept/supplier.md)| Party that provides a component, as stated in the SBOM. |
| [Unresolved license](../sbom-tool/concept/unresolved-license.md)| License that cannot be resolved to a standard SPDX id: a free-text name, a compound expression or a custom LicenseRef id. Reported as an unidentified license, keeping its URL when it has one. |
| [VEX justification](../sbom-tool/concept/vex-justification.md)| Reason a vulnerability is not affected (component not present, code not present or not executed, not adversary-controllable, inline mitigations). |
| [VEX statement](../sbom-tool/concept/vex-statement.md)| Supplier's assertion about whether a vulnerability actually affects a product (matched by purl or CPE), independent of any one SBOM. |
| [VEX status](../sbom-tool/concept/vex-status.md)| affected, under investigation, fixed or not affected. Where statements conflict the most conservative status wins. Not affected and fixed exempt a vulnerability from blocking. |
| [Vulnerability](../sbom-tool/concept/vulnerability.md)| Known weakness identified by an id (CVE, GHSA, OSV, ...) with issuer, severity, description and the components of its SBOM it affects. Can be embedded in an SBOM or found by lookup. Carries no policy status itself: that belongs to a finding. |
| [Vulnerability database](../sbom-tool/concept/vulnerability-database.md)| External vulnerability database queried by purl on request: deps.dev, GitHub Advisory Database and OSV (implemented); NVD (proposed, see dev/plans/nvd-vulnerability-adapter.md). |
| [Vulnerability finding](../sbom-tool/concept/vulnerability-finding.md)| Occurrence of one vulnerability on one consolidated component, as listed in a vulnerability report. Carries the policy status and, when a VEX statement matches, the VEX entry. |
| [Vulnerability issuer](../sbom-tool/concept/vulnerability-issuer.md)| Party that published a vulnerability record (name and URL), as stated on the vulnerability. Distinct from the vulnerability database it may have been looked up in. |
| [Vulnerability policy](../sbom-tool/concept/vulnerability-policy.md)| Maximum tolerated severity (the gate) and the vulnerabilities exempted by id. |
| [Vulnerability report](../sbom-tool/concept/vulnerability-report.md)| Vulnerabilities per component with severity, status and VEX entry, summaries and blocked vulnerabilities. |
| [Vulnerability status](../sbom-tool/concept/vulnerability-status.md)| Outcome for a finding: ok, blocked, accepted (exempted by the vulnerability policy) or, when a VEX statement exempts it, not affected or fixed. |

## Generalizations
| From | Name | To | Description |
|---|---|---|---|
| [Package URL (purl)](../sbom-tool/concept/purl.md) | is a | [Identifier](../sbom-tool/concept/identifier.md) |  |
| [Vulnerability policy](../sbom-tool/concept/vulnerability-policy.md) | is a | [Policy](../sbom-tool/concept/policy.md) |  |
| [License policy](../sbom-tool/concept/license-policy.md) | is a | [Policy](../sbom-tool/concept/policy.md) |  |
| [Vulnerability report](../sbom-tool/concept/vulnerability-report.md) | is a | [Report](../sbom-tool/concept/report.md) |  |
| [Copyright report](../sbom-tool/concept/copyright-report.md) | is a | [Report](../sbom-tool/concept/report.md) |  |
| [License report](../sbom-tool/concept/license-report.md) | is a | [Report](../sbom-tool/concept/report.md) |  |
| [Unresolved license](../sbom-tool/concept/unresolved-license.md) | is a | [License](../sbom-tool/concept/license.md) |  |
| [CPE](../sbom-tool/concept/cpe.md) | is a | [Identifier](../sbom-tool/concept/identifier.md) |  |
| [Proprietary component](../sbom-tool/concept/proprietary-component.md) | is a (role assigned by policy) | [Consolidated component](../sbom-tool/concept/consolidated-component.md) |  |
| [Reviewed component](../sbom-tool/concept/reviewed-component.md) | is a (role assigned by policy) | [Consolidated component](../sbom-tool/concept/consolidated-component.md) |  |

## Features
| From | Name | To | Description |
|---|---|---|---|
| [Component](../sbom-tool/concept/component.md) | has | [External reference](../sbom-tool/concept/external-reference.md) |  |
| [VEX statement](../sbom-tool/concept/vex-statement.md) | has | [VEX justification](../sbom-tool/concept/vex-justification.md) |  |
| [Component](../sbom-tool/concept/component.md) | has | [Component id](../sbom-tool/concept/component-id.md) |  |
| [Consolidated component](../sbom-tool/concept/consolidated-component.md) | has | [Conflict](../sbom-tool/concept/conflict.md) |  |
| [Component](../sbom-tool/concept/component.md) | has | [License assertion](../sbom-tool/concept/license-assertion.md) |  |
| [Vulnerability policy](../sbom-tool/concept/vulnerability-policy.md) | has | [Exemption](../sbom-tool/concept/exemption.md) |  |
| [Component](../sbom-tool/concept/component.md) | has | [Hash](../sbom-tool/concept/hash.md) |  |
| [SBOM](../sbom-tool/concept/sbom.md) | has | [SBOM metadata](../sbom-tool/concept/sbom-metadata.md) |  |
| [Component](../sbom-tool/concept/component.md) | has | [Identifier](../sbom-tool/concept/identifier.md) |  |
| [Vulnerability finding](../sbom-tool/concept/vulnerability-finding.md) | has | [Vulnerability status](../sbom-tool/concept/vulnerability-status.md) |  |
| [Consolidated component](../sbom-tool/concept/consolidated-component.md) | has | [Origin](../sbom-tool/concept/origin.md) |  |
| [SBOM](../sbom-tool/concept/sbom.md) | has | [Relationship](../sbom-tool/concept/dependency-relationship.md) |  |
| [Component](../sbom-tool/concept/component.md) | has | [Copyright notice](../sbom-tool/concept/copyright.md) |  |
| [SBOM](../sbom-tool/concept/sbom.md) | has | [Component](../sbom-tool/concept/component.md) |  |
| [VEX statement](../sbom-tool/concept/vex-statement.md) | has | [VEX status](../sbom-tool/concept/vex-status.md) |  |
| [SBOM](../sbom-tool/concept/sbom.md) | has | [Vulnerability](../sbom-tool/concept/vulnerability.md) |  |
| [License policy](../sbom-tool/concept/license-policy.md) | has | [Component matcher](../sbom-tool/concept/component-matcher.md) |  |

## Other Relationships
| From | Name | To | Description |
|---|---|---|---|
| [Exemption](../sbom-tool/concept/exemption.md) | accepts | [Vulnerability](../sbom-tool/concept/vulnerability.md) |  |
| [VEX statement](../sbom-tool/concept/vex-statement.md) | addresses (by id or alias) | [Vulnerability](../sbom-tool/concept/vulnerability.md) |  |
| [Vulnerability](../sbom-tool/concept/vulnerability.md) | affects (resolved via origins or purl) | [Consolidated component](../sbom-tool/concept/consolidated-component.md) |  |
| [Vulnerability](../sbom-tool/concept/vulnerability.md) | affects (within its SBOM) | [Component](../sbom-tool/concept/component.md) |  |
| [VEX statement](../sbom-tool/concept/vex-statement.md) | applies to (by purl or CPE) | [Consolidated component](../sbom-tool/concept/consolidated-component.md) |  |
| [License policy](../sbom-tool/concept/license-policy.md) | assigns | [License status](../sbom-tool/concept/license-status.md) |  |
| [Vulnerability policy](../sbom-tool/concept/vulnerability-policy.md) | assigns ok, blocked or accepted | [Vulnerability status](../sbom-tool/concept/vulnerability-status.md) |  |
| [Vulnerability policy](../sbom-tool/concept/vulnerability-policy.md) | blocks at or above | [Severity](../sbom-tool/concept/severity.md) |  |
| [Policy violation](../sbom-tool/concept/policy-violation.md) | caused by a finding with status blocked | [Vulnerability finding](../sbom-tool/concept/vulnerability-finding.md) |  |
| [Policy violation](../sbom-tool/concept/policy-violation.md) | caused by a license with status black | [License status](../sbom-tool/concept/license-status.md) |  |
| [Vulnerability finding](../sbom-tool/concept/vulnerability-finding.md) | concerns | [Vulnerability](../sbom-tool/concept/vulnerability.md) |  |
| [Relationship](../sbom-tool/concept/dependency-relationship.md) | connects | [Component](../sbom-tool/concept/component.md) |  |
| [Report](../sbom-tool/concept/report.md) | covers | [Consolidated component](../sbom-tool/concept/consolidated-component.md) |  |
| [License policy](../sbom-tool/concept/license-policy.md) | designates (via matchers) | [Reviewed component](../sbom-tool/concept/reviewed-component.md) |  |
| [License policy](../sbom-tool/concept/license-policy.md) | designates (via matchers) | [Proprietary component](../sbom-tool/concept/proprietary-component.md) |  |
| [Vulnerability report](../sbom-tool/concept/vulnerability-report.md) | evaluated under | [Vulnerability policy](../sbom-tool/concept/vulnerability-policy.md) |  |
| [License report](../sbom-tool/concept/license-report.md) | evaluated under | [License policy](../sbom-tool/concept/license-policy.md) |  |
| [Policy gate](../sbom-tool/concept/policy-gate.md) | fails on any | [Policy violation](../sbom-tool/concept/policy-violation.md) |  |
| [Consolidated component](../sbom-tool/concept/consolidated-component.md) | has (first non-blank) | [Copyright notice](../sbom-tool/concept/copyright.md) |  |
| [Consolidated component](../sbom-tool/concept/consolidated-component.md) | has (merged) | [License assertion](../sbom-tool/concept/license-assertion.md) |  |
| [License policy](../sbom-tool/concept/license-policy.md) | has rules per | [Component type](../sbom-tool/concept/component-type.md) |  |
| [Component](../sbom-tool/concept/component.md) | is of | [Component type](../sbom-tool/concept/component-type.md) |  |
| [Vulnerability](../sbom-tool/concept/vulnerability.md) | is rated | [Severity](../sbom-tool/concept/severity.md) |  |
| [Vulnerability](../sbom-tool/concept/vulnerability.md) | issued by | [Vulnerability issuer](../sbom-tool/concept/vulnerability-issuer.md) |  |
| [Vulnerability report](../sbom-tool/concept/vulnerability-report.md) | lists | [Vulnerability finding](../sbom-tool/concept/vulnerability-finding.md) |  |
| [License report](../sbom-tool/concept/license-report.md) | lists | [Policy violation](../sbom-tool/concept/policy-violation.md) |  |
| [Vulnerability report](../sbom-tool/concept/vulnerability-report.md) | lists | [Policy violation](../sbom-tool/concept/policy-violation.md) |  |
| [License policy](../sbom-tool/concept/license-policy.md) | lists (whitelist, blacklist) | [License](../sbom-tool/concept/license.md) |  |
| [Component](../sbom-tool/concept/component.md) | manufactured by | [Manufacturer](../sbom-tool/concept/manufacturer.md) |  |
| [Consolidated component](../sbom-tool/concept/consolidated-component.md) | matched by | [Identifier](../sbom-tool/concept/identifier.md) |  |
| [Vulnerability finding](../sbom-tool/concept/vulnerability-finding.md) | may be exempted by | [VEX statement](../sbom-tool/concept/vex-statement.md) |  |
| [Consolidated component](../sbom-tool/concept/consolidated-component.md) | merges | [Component](../sbom-tool/concept/component.md) |  |
| [License assertion](../sbom-tool/concept/license-assertion.md) | names | [License](../sbom-tool/concept/license.md) |  |
| [Origin](../sbom-tool/concept/origin.md) | names the component by | [Component id](../sbom-tool/concept/component-id.md) |  |
| [Reviewed component](../sbom-tool/concept/reviewed-component.md) | never overrides black | [License status](../sbom-tool/concept/license-status.md) |  |
| [Vulnerability finding](../sbom-tool/concept/vulnerability-finding.md) | on | [Consolidated component](../sbom-tool/concept/consolidated-component.md) |  |
| [VEX status](../sbom-tool/concept/vex-status.md) | overrides policy outcome with (not affected, fixed) | [Vulnerability status](../sbom-tool/concept/vulnerability-status.md) |  |
| [Vulnerability database](../sbom-tool/concept/vulnerability-database.md) | queried with | [Package URL (purl)](../sbom-tool/concept/purl.md) |  |
| [Origin](../sbom-tool/concept/origin.md) | refers to | [SBOM](../sbom-tool/concept/sbom.md) |  |
| [Report](../sbom-tool/concept/report.md) | rendered as | [Report format](../sbom-tool/concept/report-format.md) |  |
| [Copyright report](../sbom-tool/concept/copyright-report.md) | reports | [Copyright notice](../sbom-tool/concept/copyright.md) |  |
| [License report](../sbom-tool/concept/license-report.md) | reports | [License](../sbom-tool/concept/license.md) |  |
| [Vulnerability database](../sbom-tool/concept/vulnerability-database.md) | reports | [Vulnerability](../sbom-tool/concept/vulnerability.md) |  |
| [License](../sbom-tool/concept/license.md) | resolved by | [SPDX license list](../sbom-tool/concept/spdx-license-list.md) |  |
| [Component matcher](../sbom-tool/concept/component-matcher.md) | selects | [Consolidated component](../sbom-tool/concept/consolidated-component.md) |  |
| [SBOM metadata](../sbom-tool/concept/sbom-metadata.md) | states | [SBOM format](../sbom-tool/concept/sbom-format.md) |  |
| [Component](../sbom-tool/concept/component.md) | supplied by | [Supplier](../sbom-tool/concept/supplier.md) |  |
| [CVSS vector](../sbom-tool/concept/cvss.md) | yields | [Severity](../sbom-tool/concept/severity.md) |  |
| [Exemption](../sbom-tool/concept/exemption.md) | yields accepted | [Vulnerability status](../sbom-tool/concept/vulnerability-status.md) |  |

## Navigation
[List of views in namespace](./views-in-namespace.md)

[List of all Views](../views.md)


(generated by [Overarch](https://github.com/soulspace-org/overarch) with template docs/view.md.cmb)

