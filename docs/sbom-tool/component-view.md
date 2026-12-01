# Component View for the SBOM Tool CLI

## Diagram
![Component View for the SBOM Tool CLI](../sbom-tool/component-view.png)

## Description
Shows the components of the SBOM Tool CLI

## Systems
| System | Description |
|---|---|
| [GitHub Advisory Database](../sbom-tool/github-advisory.md)| GitHub's advisory database, queried through the GitHub REST API. |
| [OSV](../sbom-tool/osv.md)| Google's open source vulnerability database (osv.dev), queried by purl. |
| [deps.dev](../sbom-tool/deps-dev.md)| Google's open source insights service (deps.dev), queried by purl for vulnerability data. |

## Components
| Component | Description |
|---|---|
| [Command-Line Interface](../sbom-tool/component/command-line-interface.md)| Parses arguments, wires the components, prints output and sets the exit code. |
| [Component Consolidation](../sbom-tool/component/component-consolidation.md)| Merges components describing the same package and holds them in the repository. |
| [License Classifier](../sbom-tool/component/license-classifier.md)| Classifies component licenses against the policy and enriches them from the SPDX license list. |
| [Policy Reader](../sbom-tool/component/policy-reader.md)| Reads and validates license and vulnerability policy files. |
| [Report Generator](../sbom-tool/component/report-generator.md)| Builds the license, copyright and vulnerability reports from the repository. |
| [Report Renderers](../sbom-tool/component/report-renderers.md)| Render report data as markdown or JSON. |
| [SBOM Readers](../sbom-tool/component/sbom-readers.md)| Parse CycloneDX and SPDX files into the canonical SBOM model. |
| [VEX Processor](../sbom-tool/component/vex-processor.md)| Reads OpenVEX documents and applies their statements to vulnerabilities. |
| [Vulnerability Classifier](../sbom-tool/component/vulnerability-classifier.md)| Classifies component vulnerabilities by severity (CVSS) against the policy. |
| [Vulnerability Lookup](../sbom-tool/component/vulnerability-lookup.md)| Opt-in live lookup of vulnerabilities by purl in OSV, deps.dev and GitHub advisories. |

## Synchronous Requests
| From | Name | To | Technology | Description |
|---|---|---|---|---|
| [SBOM Readers](../sbom-tool/component/sbom-readers.md) | Adds components | [Component Consolidation](../sbom-tool/component/component-consolidation.md) | function call |  |
| [Report Generator](../sbom-tool/component/report-generator.md) | Applies VEX statements | [VEX Processor](../sbom-tool/component/vex-processor.md) | function call |  |
| [Vulnerability Classifier](../sbom-tool/component/vulnerability-classifier.md) | Applies VEX statements | [VEX Processor](../sbom-tool/component/vex-processor.md) | function call |  |
| [Command-Line Interface](../sbom-tool/component/command-line-interface.md) | Builds reports | [Report Generator](../sbom-tool/component/report-generator.md) | function call |  |
| [Report Generator](../sbom-tool/component/report-generator.md) | Classifies licenses | [License Classifier](../sbom-tool/component/license-classifier.md) | function call |  |
| [Report Generator](../sbom-tool/component/report-generator.md) | Classifies vulnerabilities | [Vulnerability Classifier](../sbom-tool/component/vulnerability-classifier.md) | function call |  |
| [Vulnerability Lookup](../sbom-tool/component/vulnerability-lookup.md) | Looks up vulnerabilities (opt-in) | [deps.dev](../sbom-tool/deps-dev.md) | HTTPS/JSON |  |
| [Vulnerability Lookup](../sbom-tool/component/vulnerability-lookup.md) | Looks up vulnerabilities (opt-in) | [OSV](../sbom-tool/osv.md) | HTTPS/JSON |  |
| [Command-Line Interface](../sbom-tool/component/command-line-interface.md) | Looks up vulnerabilities (opt-in) | [Vulnerability Lookup](../sbom-tool/component/vulnerability-lookup.md) | function call |  |
| [Vulnerability Lookup](../sbom-tool/component/vulnerability-lookup.md) | Looks up vulnerabilities (opt-in) | [GitHub Advisory Database](../sbom-tool/github-advisory.md) | HTTPS/JSON |  |
| [Command-Line Interface](../sbom-tool/component/command-line-interface.md) | Reads SBOMs | [SBOM Readers](../sbom-tool/component/sbom-readers.md) | function call |  |
| [Command-Line Interface](../sbom-tool/component/command-line-interface.md) | Reads SPDX license list | [License Classifier](../sbom-tool/component/license-classifier.md) | function call |  |
| [Command-Line Interface](../sbom-tool/component/command-line-interface.md) | Reads VEX documents | [VEX Processor](../sbom-tool/component/vex-processor.md) | function call |  |
| [Report Generator](../sbom-tool/component/report-generator.md) | Reads components | [Component Consolidation](../sbom-tool/component/component-consolidation.md) | function call |  |
| [Command-Line Interface](../sbom-tool/component/command-line-interface.md) | Reads policies | [Policy Reader](../sbom-tool/component/policy-reader.md) | function call |  |
| [Command-Line Interface](../sbom-tool/component/command-line-interface.md) | Renders reports | [Report Renderers](../sbom-tool/component/report-renderers.md) | function call |  |
| [Policy Reader](../sbom-tool/component/policy-reader.md) | Stores policies | [Component Consolidation](../sbom-tool/component/component-consolidation.md) | function call |  |
| [Vulnerability Lookup](../sbom-tool/component/vulnerability-lookup.md) | Stores vulnerabilities | [Component Consolidation](../sbom-tool/component/component-consolidation.md) | function call |  |
| [Policy Reader](../sbom-tool/component/policy-reader.md) | Validates license policy | [License Classifier](../sbom-tool/component/license-classifier.md) | function call |  |
| [Policy Reader](../sbom-tool/component/policy-reader.md) | Validates vulnerability policy | [Vulnerability Classifier](../sbom-tool/component/vulnerability-classifier.md) | function call |  |

## Navigation
[List of views in namespace](./views-in-namespace.md)

[List of all Views](../views.md)


(generated by [Overarch](https://github.com/soulspace-org/overarch) with template docs/view.md.cmb)

