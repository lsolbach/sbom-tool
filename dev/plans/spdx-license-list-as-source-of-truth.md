# Plan: SPDX License List as the Source of Truth

**Status:** proposed
**Date:** 2026-12-03
**Related:** [dev/ideas.md](../ideas.md) ("SPDX Licenses"), risk `:sbom-tool.risk/spdx-license-list-underused`, goal `:sbom-tool.goal/license-reporting`, concept `:sbom-tool.concept/spdx-license-list`, [proprietary-components.md](proprietary-components.md) (the report entries and statuses this plan extends)

Implementation plan for the first two bullets of the "SPDX Licenses" idea: use the loaded SPDX license list to decide whether a license id is identifiable, and flag deprecated ids distinctly. The SPDX exception list (`exceptions.json`, now bundled next to `licenses.json`) is used the same way to validate the exception in `<license> WITH <exception>` expressions. The third bullet (refreshing the lists at runtime) is split off, see Non-goals and Follow-ups.

## Goals

1. `license/spdx-identifiable?` decides by the loaded SPDX license list: an id that is not on the list (unknown, misspelled) is no longer counted as identified.
2. Deprecated SPDX license and exception ids (`isDeprecatedLicenseId`) are visible in the reports, distinctly from unidentified ones.
3. The exception of a `WITH` expression is validated against the SPDX exception list: an unknown exception id makes the license unidentified.
4. Without a loaded list the behavior stays as today (the `LicenseRef-` heuristic, no exception check), so library and test use without a list is unchanged.
5. Whitelist/blacklist handling, the `:proprietary`/`:reviewed` precedence and all existing report keys and CLI options stay unchanged.

## Non-goals

- Fetching or refreshing the lists from GitHub at runtime (network I/O, trust, failure behavior; see Follow-ups).
- Checking that an exception is applicable to the license it is attached to (the SPDX list does not model this).
- Normalizing ids in the policy (whitelist/blacklist matching stays exact on the id string).
- Changing the severity of any status: a deprecated or unknown id does not by itself make a license `:black`.

## Problem

`domain.license/spdx-identifiable?` ([license.clj:270](../src/sbom_tool/domain/license.clj#L270)) calls an id resolvable when it has no `LicenseRef-` prefix. A misspelled id such as `Apache-2` or `MIT-License` therefore counts as identified, and `report/unidentified-licenses` ([report.clj:153](../src/sbom_tool/application/report.clj#L153)) does not list the component. The list is already loaded for every run (`initialize-state`, [cli.clj:198](../src/sbom_tool/adapter/ui/cli.clj#L198)) and used for names and URLs, and `adapter.license.spdx/map-license-entry` reads `:deprecated?` for every entry, but no report uses it (for example `GPL-2.0+` is deprecated in the bundled snapshot, whose `licenseListVersion` is the git commit `4103e93`). The exception part of `GPL-2.0-only WITH Classpath-exception-2.0` is not checked at all: `license-choices` tokenizes such an id as a single token and nothing reads the exception list, which is now bundled as [resources/spdx/exceptions.json](../resources/spdx/exceptions.json) (86 exceptions, one deprecated) but not yet loaded.

Consequence: license reports can overstate how many components are identified (risk `spdx-license-list-underused`).

## Design

### Loading the exception list

- `adapter.license.spdx` gets `read-exception-list` next to `read-license-list`: it reads `exceptions.json` (key `:exceptions`, id `:licenseExceptionId`) into a map of exception id to `{:name :license-url :deprecated?}`, with the same bundled-default fallback (`spdx/exceptions.json`) and the same error types (`:spdx-license-list-not-found`, `:malformed-spdx-license-list`, with the path in the message so the two files are distinguishable).
- `repository` stores it as `:spdx-exceptions` with an accessor `spdx-exceptions` (nil when not loaded, like `spdx-licenses`); `initialize-state` loads it.
- New CLI option `-E, --spdx-exception-list PATH` (`json/exceptions.json` from spdx/license-list-data), falling back to the bundled snapshot, mirroring `-L`. This is a public contract addition (Tier 3, additive; see open question 8). The two files should come from the same SPDX release; the tool does not check that.

### Identifiability against the lists

`spdx-identifiable?` gets a second arity `[spdx-lists license]`, where `spdx-lists` is `{:licenses ... :exceptions ...}` as data (nil or empty `:licenses` means "no list"). The one-argument arity is removed, and the call site in `report/unidentified-licenses` passes the two lists from the repository. Layering is unchanged: the domain function takes the lists as data, like `spdx-license-name`.

Rules per id, after `license-choices` has expanded AND/OR:

- No license list loaded (nil or empty): current heuristic (not `LicenseRef-`); a `WITH` clause is not checked.
- `LicenseRef-...` / `DocumentRef-...:LicenseRef-...`: not identifiable (as today).
- Otherwise: identifiable iff the id is a key of the license list.
- Two syntax forms that are common in real SBOMs and must not become false negatives:
  - the `+` suffix (`Apache-2.0+`): identifiable iff the base id is on the list, then reported as deprecated (SPDX deprecated the `+` form);
  - `<license> WITH <exception>` (`GPL-2.0-only WITH Classpath-exception-2.0`): today `license-choices` tokenizes such an id as one token. The id normalizer splits it at `WITH` (case-sensitive, per SPDX) into the license part, which follows the rules above, and the exception id, which must be a key of the exception list. An unknown exception makes the whole license unidentified. With no exception list loaded the exception is not checked. A `WITH` without an exception id or a second `WITH` is malformed, hence unidentified. `AND`/`OR` splitting in `license-choices` is unchanged; each resulting choice id may carry a `WITH` clause (`(A WITH X) OR B` is split correctly because `WITH` binds tighter than `AND`/`OR`; the tokenizer must keep the `WITH` clause attached to its license, see step 3).
- `AdditionRef-...` exceptions (`LicenseRef` style custom additions, e.g. `GPL-2.0-only WITH AdditionRef-foo`) are treated like `LicenseRef-`: not identifiable.

### Deprecated ids

- `license/license-entry` adds `:deprecated? true` when the license id (or its base id for the `+` form) or the exception id is deprecated in its list, and adds no key otherwise. This is additive: consumers that ignore the key see no change, and every existing report stays byte-identical when no deprecated id is present.
- The markdown renderers mark the entry (`MIT` unchanged, `GPL-2.0+` rendered with a `(deprecated)` note in the License Name column).
- New report `deprecated-licenses`: components with at least one deprecated license id, with the entries. This is a new report key (Tier 3, additive).
- `license-status-summary` and all status values are unchanged.

### Unknown versus unidentified

An unknown id keeps `:reason :unidentified-license` (see open question 2). It appears in the entry with `:license-name nil`, as `LicenseRef-` entries do now.

### Model

- The risk `spdx-license-list-underused` is removed or narrowed to the runtime refresh once steps 1-6 are done.
- Concept `spdx-license-list`: description mentions identifiability, deprecation and the exception list (or a new concept `spdx-exception-list`, Tier 1, if the maintainer prefers separate concepts).
- Proposed decision `license-identifiability-by-spdx-list` (implements `:sbom-tool.goal/license-reporting`): lists as source of truth for ids and exceptions, heuristic fallback without a list, `+` and `WITH` tolerated and checked. Tier 3 because report content and a CLI option change.

## Step-by-step implementation

Each step is testable with `bb test`. Existing tests are not changed to pass; where behavior intentionally changes (unknown id), tests are added next to them.

1. **Pin the current behavior** ([license_test.clj](../test/sbom_tool/domain/license_test.clj), [report_test.clj](../test/sbom_tool/application/report_test.clj)): tests for the no-list fallback (heuristic), compound expressions, `LicenseRef-` ids and a free-text name, so the behavior without a list is locked before the change.
2. **Exception list adapter and state** ([adapter/ui/errors.clj](../src/sbom_tool/adapter/ui/errors.clj) friendly messages name the file kind (license list or exception list), [adapter/license/spdx.clj](../src/sbom_tool/adapter/license/spdx.clj), [repository.clj](../src/sbom_tool/application/repository.clj), [cli.clj](../src/sbom_tool/adapter/ui/cli.clj)): `read-exception-list`, `:spdx-exceptions` state and accessor, load in `initialize-state`, `-E` option. Tests in [spdx_test.clj](../test/sbom_tool/adapter/license/spdx_test.clj) (bundled default, custom path, not found, malformed JSON, the deprecated flag) and `cli_test.clj` (option parsed, state loaded).
3. **Domain**: `spdx-identifiable?` with the lists (arity 2), a private helper that normalizes an id (`+`, `WITH`) to `{:license-id :plus? :exception-id}`, and `deprecated?` helper. `license-choices` must keep a `WITH` clause attached to its license when splitting on `AND`/`OR` (today's tokenizer would turn `GPL-2.0-only WITH X` into one text run, which is already correct; add tests for `(A WITH X) OR B` and `A WITH X AND B WITH Y` to pin it). Tests: known id, unknown id, compound with one unknown id, `+` form, known and unknown `WITH` exception, deprecated exception, malformed `WITH`, `AdditionRef-`, nil lists.
4. **Entry shape**: `license-entry` adds `:deprecated? true` only when deprecated. Tests in `license_test.clj` and `report_test.clj` (entry without the key for non-deprecated ids).
5. **Application**: `unidentified-licenses` passes the lists; new `deprecated-licenses` report function in [report.clj](../src/sbom_tool/application/report.clj). Tests with hand-built state (as [report_test.clj:51](../test/sbom_tool/application/report_test.clj#L51)): unknown id is listed, deprecated id is in `deprecated-licenses` and not in `unidentified-licenses`, `:proprietary`/`:reviewed` precedence unchanged.
6. **CLI and markdown**: register the `deprecated-licenses` report key and the bundle entry ([cli.clj:45,72](../src/sbom_tool/adapter/ui/cli.clj#L45)), renderer, heading and deprecated marker in [markdown.clj](../src/sbom_tool/adapter/report/markdown.clj). Tests in `cli_test.clj` and the markdown test.
7. **Documentation**: README and [docs-src/usage.md](../docs-src/usage.md) (new report, meaning of "unidentified" now, `-L` list). `docs/` is generated and not regenerated unless asked.
8. **Model** (after the maintainer approves the decisions): the decision and its `:implements`, concept and use case descriptions, the risk update, then validate with `java -jar tools/overarch.jar -m models -S '{:namespace-prefix "sbom-tool"}'`.
9. **Ideas and status**: update [dev/ideas.md](../ideas.md) to link this plan. The maintainer moves the plan status; the agent proposes it with evidence.

## File-by-file summary

| File | Change |
|---|---|
| [src/sbom_tool/domain/license.clj](../src/sbom_tool/domain/license.clj) | `spdx-identifiable?` arity 2, id normalization, `:deprecated?` in `license-entry` |
| [src/sbom_tool/adapter/license/spdx.clj](../src/sbom_tool/adapter/license/spdx.clj) | `read-exception-list`, bundled default `spdx/exceptions.json` |
| [src/sbom_tool/adapter/ui/errors.clj](../src/sbom_tool/adapter/ui/errors.clj) | friendly messages for the exception list errors |
| [src/sbom_tool/application/repository.clj](../src/sbom_tool/application/repository.clj) | `:spdx-exceptions` state and accessor |
| [src/sbom_tool/application/report.clj](../src/sbom_tool/application/report.clj) | pass the lists, `deprecated-licenses` |
| [src/sbom_tool/adapter/ui/cli.clj](../src/sbom_tool/adapter/ui/cli.clj) | `-E` option, load the exception list, new report key and bundle entry |
| [src/sbom_tool/adapter/report/markdown.clj](../src/sbom_tool/adapter/report/markdown.clj) | deprecated marker, renderer and heading |
| `test/sbom_tool/domain/license_test.clj`, `test/sbom_tool/application/report_test.clj`, `test/sbom_tool/adapter/ui/cli_test.clj`, markdown report test | new tests per step |
| [README.md](../README.md), [docs-src/usage.md](../docs-src/usage.md) | documentation |
| `models/sbom-tool/decisions.edn`, `risks.edn`, `concepts.edn`, `use-cases.edn` | decision, risk, descriptions (maintainer-gated) |

`resources/spdx/exceptions.json` is already added by the maintainer; `licenses.json` was refreshed with it (both now `licenseListVersion` `4103e93`).

## Verification

- `bb test` passes before and after the change (157 tests, 673 assertions at 2026-12-03), with no existing test modified to pass.
- Without `-L` the bundled snapshot is used, so the change is active in every normal run. A run over a SBOM without unknown or deprecated ids produces the same output as before (compare the `all-license` report before and after).
- Manual check with the tool's own SBOM and a hand-made SBOM containing `MIT`, `GPL-2.0+`, `Apache-2`, `GPL-2.0-only WITH Classpath-exception-2.0`, `GPL-2.0-only WITH Bogus-exception` and `LicenseRef-x`: expected result is MIT identified, `GPL-2.0+` identified and deprecated, `Apache-2` unidentified, the valid `WITH` id identified, the `Bogus-exception` id unidentified, `LicenseRef-x` unidentified. Repeat with `-L`/`-E` pointing at the files and with a missing file (clear error, naming the file).
- Model validation is clean after step 8.
- `review-agent` (conformance: no I/O in `domain`/`application`) first, then `code-review`.

## Risks / open questions

Owner: maintainer unless stated.

1. **Stale snapshot gives false "unidentified".** The bundled lists (`licenseListVersion` `4103e93`) lag behind SPDX releases, so a new valid id can be reported as unidentified. Mitigation: `-L` with a current file; the runtime refresh (Follow-ups) removes the problem. Acceptable?
2. **Distinct reason for unknown ids?** Keep `:unidentified-license` (additive, default of this plan), or add `:unknown-license-id`. A new reason value is visible to report consumers.
3. **Case sensitivity.** SPDX ids are case-insensitive by specification. Default: exact match, like the policy. A case-insensitive lookup would need a matching decision for the whitelist/blacklist.
4. **Deprecated and the `+` form.** Reporting `Apache-2.0+` as deprecated follows the SPDX specification, but changes what a user sees for a common legacy form. Confirm.
5. **Exception applicability.** A known exception attached to a license it does not apply to (`MIT WITH Classpath-exception-2.0`) passes: the SPDX lists do not model applicability (Non-goal).
6. **New report key** `deprecated-licenses` is a public contract addition (Tier 3). Alternative: only the marker in existing reports, no new report.
7. **Policy interaction.** A deprecated or unknown id on the whitelist stays `:white`. Confirm that status must not change.
8. **New `-E` option.** `-E, --spdx-exception-list PATH` mirrors `-L` and is a public contract addition (Tier 3). Alternative: no option, the exceptions come only from the bundled snapshot (smaller contract, but a stale exception list could not be worked around).
9. **One failure for two files.** If `-E` is missing or malformed the run fails with exit code as for `-L` (see [cli-error-codes.md](cli-error-codes.md)). Confirm that the same failure policy applies.

## Decisions

Open, to be recorded after the maintainer answers questions 1-9.

## Follow-ups

- Runtime refresh of the lists from `spdx/license-list-data` (idea in [dev/ideas.md](../ideas.md)): needs a decision on transport, trust, failure behavior (cf. `failure-policy-by-input-kind`) and the non-goal `no-cross-run-caching`.
- Close the risk `spdx-license-list-underused` when all of the above is done.
