# Plan: Make Failed Live Vulnerability Lookups Visible

**Status:** implemented
**Date:** 2026-12-01
**Related:** [dev/ideas.md](../ideas.md) ("Vulnerability Database Adapters" -- treat lookup errors differently from "no additional vulnerabilities"), decisions `:sbom-tool.decision/opt-in-fail-soft-live-lookup` and `:sbom-tool.decision/failure-policy-by-input-kind`, risk `:sbom-tool.risk/failed-lookup-looks-like-clean-result`, requirement `:sbom-tool.requirement/fault-tolerant-lookups`, goal `:sbom-tool.goal/ci-gate`, use cases `:sbom-tool.usecase/lookup-vulnerabilities`, `:sbom-tool.usecase/generate-vulnerability-report`, `:sbom-tool.usecase/enforce-policy-gate`; [cli-error-codes.md](cli-error-codes.md) (the exit code scheme this plan extends); the three adapter plans ([deps-dev](deps-dev-vulnerability-adapter.md), [osv](osv-vulnerability-adapter.md), [github-advisory](github-advisory-vulnerability-adapter.md)).

Evidence revision: `2fce78a` (main). The working tree had unrelated uncommitted changes under `.github/` and `.claude/` at the time of writing; no source files were modified.

Keep live lookups fail-soft (a failed lookup still never aborts the run), but stop a degraded lookup from looking like a clean result: record which components could not be checked, show that in the vulnerability reports and on stderr, and let a CI gate opt in to failing on it.

## Goals

- A report consumer can tell "looked up, nothing found" from "could not look up" per component.
- `--fail-on-violations` users can opt in to a distinct exit status when a live lookup was incomplete.
- Default behavior stays fail-soft and backwards compatible in everything except one additive report entry and one extra stderr line.
- The three live adapters (deps.dev, OSV, GitHub Advisory) report failures the same way.

## Non-goals

- Retrying, backoff or rate-limit handling (follow-up).
- Reporting purls that are never looked up because they are unsupported, unversioned or a "lookup miss" (see Follow-ups: a coverage report). They are not failures.
- Changing how local inputs fail (SBOM, policy, VEX, SPDX list, key files keep aborting the run, per `failure-policy-by-input-kind`).
- The SBOM-embedded vulnerability data. "Incomplete" only qualifies the live-lookup supplement.
- The NVD adapter ([plan](nvd-vulnerability-adapter.md)). It should adopt the mechanism once it exists.

## Problem

Verified in the code at `2fce78a`:

- All three adapters catch `ExceptionInfo` from the HTTP layer, print `Warning: ...` on `*err*` through `fns/warn`, and substitute no vulnerabilities: [osv.clj:162-164](../src/sbom_tool/adapter/vulnerability/osv.clj#L162-L164) (per id, resolved to `nil`), [osv.clj:190-196](../src/sbom_tool/adapter/vulnerability/osv.clj#L190-L196) (per chunk, every purl in it gets `#{}`), [deps_dev.clj:104-122](../src/sbom_tool/adapter/vulnerability/deps_dev.clj#L104-L122) (per purl or per advisory id), [github_advisory.clj:210-216](../src/sbom_tool/adapter/vulnerability/github_advisory.clj#L210-L216) (per ecosystem chunk, every purl gets `[]`).
- `repo/external-vulnerabilities` is a plain `purl -> vector` map, so a purl that failed and a purl that has no findings are the same value (`[]`).
- `report/vulnerabilities-by-component` omits components without vulnerabilities, so a failed component simply does not appear.
- `cli/violations?` looks only at `blacklisted-licenses` and `blocked-vulnerabilities`. With `--fail-on-violations`, an outage of the vulnerability source yields exit code 0, the same as a clean run.

This is recorded as a known weakness in the two decisions above and as the risk `failed-lookup-looks-like-clean-result` (affects goal `ci-gate`). The README already warns that "no data" reads as "no known vulnerabilities"; for live lookups this plan closes that gap.

## Design

### Proposed acceptance criteria (for the maintainer to confirm or change)

1. With `-D osv|deps-dev|github-advisory` and at least one failed request, the vulnerability reports state that the lookup was incomplete and list the components that could not be checked. The exit code is unchanged (0, or 1 for violations).
2. With every request successful, the status says `:complete`, and the output is otherwise identical to today.
3. With `-D none`, the status says `:not-requested`. No lookup was attempted, so nothing is "incomplete". Combined with `--fail-on-lookup-errors`, it is a CLI usage error (exit 3), see the decision on risk 4.
4. With `--fail-on-lookup-errors` and an incomplete lookup, the process exits with the new code (see Decisions) and prints why on stderr. Policy violations keep precedence (exit 1).
5. Unsupported or unversioned purls and plain lookup misses are not reported as failures.
6. No API key or request header appears in any recorded failure message or report.

### Recording failures

A failure is recorded as plain data, `{:source :osv|:deps-dev|:github-advisory, :purls #{...}, :message "..."}`, where `:purls` is the set of purls whose result is unreliable and `:message` is the existing `ex-message`.

`repo/state` gets a new key `:lookup-failures` (a vector), with two functions in [repository.clj](../src/sbom_tool/application/repository.clj), next to `external-vulnerabilities`:

- `record-lookup-failure!` conj-es a failure map with `swap!`. It is atom-safe under the adapters' `bounded-pmap`.
- `lookup-failures` returns the vector (empty when nothing failed or no source was used).

The adapters already require `repo` (they implement `read-vulnerability-sources`), so no dependency is added. The core stays free of I/O: the adapters only hand it data. `initialize-state` in [cli.clj](../src/sbom_tool/adapter/ui/cli.clj) resets `:lookup-failures` and stores the chosen `:vulnerability-source` in state, before it calls `read-vulnerability-sources`. This avoids stale failures across runs in one process (tests, REPL), which matters because `repo/state` is a process-global atom.

The warning on stderr stays as it is. Recording is in addition.

Where each adapter records (granularity is what the adapter knows):

| Adapter | Failure site | `:purls` |
|---|---|---|
| deps.dev | version lookup failed | that purl |
| deps.dev | advisory lookup failed | the purl being processed (`fetch-advisory` caches only successes, so another purl retries and records its own failure) |
| GitHub Advisory | chunk failed | every purl in the chunk |
| OSV | batch chunk failed | every purl in the chunk |
| OSV | record (`/v1/vulns/{id}`) failed | every purl whose id set contains that id, resolved in `fetch-all-vulnerabilities` after `purl->ids` is known |

The OSV record case needs care because of how the caches work today; see "Cache handling" below.

### Cache handling

What the code does today (`2fce78a`):

| Cache | Defined as | Caches | Consequence |
|---|---|---|---|
| OSV `vulnerability-cache` ([osv.clj:150](../src/sbom_tool/adapter/vulnerability/osv.clj#L150)) | `def` of a process-global atom, docstring says "Run-scoped" | the mapped record, or `nil` for a failed lookup **and** for a record with no usable id | In a run, the failure warns once, and every other purl sharing that id silently gets nothing. Across runs in one process (tests, REPL; the CLI runs once per process) a failure stays cached and hides a later success, and a mock in one test leaks into the next. |
| deps.dev `advisory-cache` ([deps_dev.clj:84](../src/sbom_tool/adapter/vulnerability/deps_dev.clj#L84)) | same, global | successes and "no usable id" (`nil`); a failure throws before `swap!`, so it is **not** cached | Failures are safe, but a cached success leaks across tests and runs. |
| GitHub Advisory | no cache | - | - |
| `repo/state` | global atom | `:external-vulnerabilities`, new `:lookup-failures` | `initialize-state` overwrites `:external-vulnerabilities` only through `read-vulnerability-sources`, and the `:none` method is a no-op, so a previous run's data survives a `-D none` run in the same process. |

Proposed solution (keeps all public function signatures):

1. **Make the adapter caches truly run-scoped.** `fetch-all-vulnerabilities` creates a fresh `(atom {})` and passes it to the private fetch functions; the global `def`s are removed. For deps.dev the public one-argument `fetch-vulnerabilities` stays (it creates its own cache), and a two-argument arity takes the run's cache. Nothing outlives a run, so there is nothing to reset, and tests need no `#'` var access to private atoms.
2. **Cache the outcome, not just the value.** A cache entry is `[:ok vulnerability-or-nil]` or `[:failed message]`. "No usable id" (`[:ok nil]`) and "request failed" (`[:failed ...]`) are then distinguishable.
3. **Do not retry a failed id within a run.** Retrying per referencing purl would multiply requests and warnings during an outage. The failure is cached for the run (one warning, as today) and retry is the separate follow-up.
4. **Resolve failed ids to purls after the warm-up.** Once the warm-up `bounded-pmap` over `all-ids` is done, take the ids whose entry is `[:failed ...]` and, for each, record one failure with `:purls` = all purls whose id set contains it, and the already-built warning text as `:message`. This is the only place that needs the `purl->ids` map, and it runs single-threaded.
5. **Clear run state at the start of every run.** `initialize-state` resets `:lookup-failures` **and** `:external-vulnerabilities` before `read-vulnerability-sources`, so the `:none` path cannot show data from an earlier run. This is the same root cause, but it also fixes today's behavior for repeated in-process runs, so it goes in as its own small step with its own test.

Why not the alternatives: not caching failures at all (retry storm, repeated warnings); a global cache with a manual reset function (a reset call that every test and the REPL must remember); keeping the global cache and adding a failure marker (fixes the in-run mapping but not the cross-run leak).

### Reporting

New report function `report/vulnerability-lookup-status` in [report.clj](../src/sbom_tool/application/report.clj) (pure, over `repo` state):

```clojure
{:source :osv                       ; or :none
 :status :incomplete                ; :not-requested | :complete | :incomplete
 :failed-components [{:id ... :name "lodash" :version "4.17.20" :purl "pkg:npm/lodash@4.17.20"}]
 :failures [{:source :osv :purl-count 12 :message "..."}]}
```

`:failed-components` maps failed purls back to consolidated components through `::sbom/identifiers ::sbom/purl`, so the report speaks about components, as the other vulnerability reports do. `:failures` carries one entry per recorded failure for diagnosis.

Wiring in [cli.clj](../src/sbom_tool/adapter/ui/cli.clj): a new `--report` key `:vulnerability-lookup-status`, included in `all-vulnerabilities` (and therefore `all`). The edn and json outputs need no change (they print or serialize the data). The markdown adapter gets a renderer and a heading in [markdown.clj](../src/sbom_tool/adapter/report/markdown.clj) (a status line plus a component table, none when complete).

Adding a key to `all-vulnerabilities` changes the report output format: additive, but a public contract (Tier 3).

### Visible by default on stderr

After the report is printed, `run` prints one warning line when the status is `:incomplete`, for example `Warning: vulnerability lookup incomplete for 3 component(s); results may be missing vulnerabilities (see report vulnerability-lookup-status)`. Stdout is untouched, so existing consumers of the report are unaffected.

### Opt-in strict exit

New option `--fail-on-lookup-errors` (no short option; all useful letters are close to taken). When set and the status is `:incomplete` and there are no policy violations, `dispatch` returns `{:exit-code lookup-incomplete-exit-code :message "..."}`. `-main` already prints a `:message` on stderr. The constant is `4`, next to the existing ones in `cli.clj`:

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Policy violation (`--fail-on-violations`) |
| `2` | Runtime/data error |
| `3` | CLI usage error |
| `4` | **New:** `--fail-on-lookup-errors` and a live vulnerability lookup was incomplete |

If violations exist, `1` wins: the gate fails either way, and the stronger statement is the violation. The tool still prints the incomplete status.

### Decisions to record (proposed, Tier 3)

- New decision `:sbom-tool.decision/report-lookup-failures` (maturity `:proposed`, tag `"solution strategy"`): lookups stay fail-soft by default, but failures are data (recorded, reported, warned) and a strict exit is opt-in. `:implements` goal `ci-gate`, requirement `fault-tolerant-lookups`, goal `live-vulnerability-lookup`.
- This amends the "known weakness" paragraphs of `opt-in-fail-soft-live-lookup` and `failure-policy-by-input-kind`. It does **not** supersede them: option 3 of the latter (distinguish by input kind) stays. Whether to edit their text or only reference the new decision is for the maintainer.
- Once implemented, `risk/failed-lookup-looks-like-clean-result` is mitigated (its mitigation text points at the idea). Whether to update it, lower it or keep it with a residual (opt-in strictness, unsupported purls still silent) is for the maintainer.

## Step-by-step implementation

Each step is independently testable with `bb test`. The model steps follow the [model change policy](../.claude/references/model-change-policy.md); only the maintainer applies Tier 3.

1. **Record failures in the repository** ([repository.clj](../src/sbom_tool/application/repository.clj)): `record-lookup-failure!`, `lookup-failures`, and the `initialize-state` reset (plus storing `:vulnerability-source`). Test in `repository_test.clj`.
2. **Report function** ([report.clj](../src/sbom_tool/application/report.clj)): `vulnerability-lookup-status` with the three statuses and the purl-to-component mapping. Test in `report_test.clj` with hand-built state: complete, incomplete, not-requested, a failed purl that matches no component, one purl shared by two source documents.
3. **deps.dev adapter**: record at the two failure sites; run-scoped advisory cache (see "Cache handling"). Test with `with-redefs` on `http/execute-json` and `fns/warn`, as [github_advisory_test.clj](../test/sbom_tool/adapter/vulnerability/github_advisory_test.clj#L118) does. The deps.dev and OSV tests have no failure-path tests yet; these are the first.
4. **GitHub Advisory adapter**: record at chunk failure. Test: one failing chunk, one passing chunk.
5. **OSV adapter**: record at chunk failure, and at record failure with the run-scoped cache and failed-id resolution described in "Cache handling". Test: chunk failure, record failure for an id shared by two purls (one failure, both purls listed, one warning), a successful second `fetch-all-vulnerabilities` call after a failing one in the same process (no stale cache), a record with no usable id (not a failure).
5a. **Clear run state** (`initialize-state`): resets `:lookup-failures` and `:external-vulnerabilities`. Test: a run with a source followed by a `-D none` run shows no external vulnerabilities and status `:not-requested`.
6. **CLI**: the new report key and bundle entry, `--fail-on-lookup-errors`, exit code `4`, the stderr warning, the precedence over violations. Tests in `cli_test.clj` (`run`/`dispatch` with state set up directly, like the existing `run-fail-on-violations-test`).
7. **Markdown rendering**: renderer and heading. Test in the markdown report test.
8. **Documentation**: README and [docs-src/usage.md](../docs-src/usage.md) (option, report key, exit code `4`, the new `-D` behavior on failure). The `docs/` folder is generated; do not regenerate it unless asked.
9. **Model** (after the maintainer approves the decisions): the new decision and its `:implements` relations, a requirement for visible lookup completeness (Tier 1), updates to the use case descriptions, and the risk update. Validate with `java -jar tools/overarch.jar -m models -S '{:namespace-prefix "sbom-tool"}'`. Check [code.edn](../models/sbom-tool/code.edn) for entries on `repository`/`report`/`cli` that need the new functions (only if those namespaces are modelled at function level).
10. **Plan status**: propose `in-progress` when step 1 starts and `implemented` when all steps pass, for the maintainer to apply. Update [dev/ideas.md](../ideas.md) to link this plan.

## File-by-file summary

| File | Change |
|---|---|
| [src/sbom_tool/application/repository.clj](../src/sbom_tool/application/repository.clj) | `:lookup-failures` state, `record-lookup-failure!`, `lookup-failures` |
| [src/sbom_tool/application/report.clj](../src/sbom_tool/application/report.clj) | `vulnerability-lookup-status` |
| [src/sbom_tool/adapter/vulnerability/deps_dev.clj](../src/sbom_tool/adapter/vulnerability/deps_dev.clj), [github_advisory.clj](../src/sbom_tool/adapter/vulnerability/github_advisory.clj), [osv.clj](../src/sbom_tool/adapter/vulnerability/osv.clj) | Record failures next to the existing warnings |
| [src/sbom_tool/adapter/ui/cli.clj](../src/sbom_tool/adapter/ui/cli.clj) | Report key and bundle entry, `--fail-on-lookup-errors`, exit code `4`, stderr warning, state reset |
| [src/sbom_tool/adapter/report/markdown.clj](../src/sbom_tool/adapter/report/markdown.clj) | Renderer and heading for the status |
| `test/sbom_tool/application/{repository,report}_test.clj`, `test/sbom_tool/adapter/vulnerability/*_test.clj`, `test/sbom_tool/adapter/ui/cli_test.clj`, markdown report test | New tests per step |
| [README.md](../README.md), [docs-src/usage.md](../docs-src/usage.md) | Option, report, exit code, behavior |
| `models/sbom-tool/decisions.edn`, `use-cases.edn`, `risks.edn`, requirements file | Decision, requirement, descriptions, risk (maintainer-gated) |

## Verification

- `bb test` passes before and after, with no existing test changed to pass (`test-agent` rule). The default `all-license` report and any report without a live source stay byte-identical.
- The new tests cover every acceptance criterion above. Criterion 6 (no secrets) is checked by a test that fails a request made with an API key and asserts the key string is absent from the recorded message and the rendered report.
- Manual check with a source that cannot be reached, for example `-D osv` with the network disabled or a proxy that refuses: the report shows `:incomplete`, stderr shows the warning, exit code is 0, and 4 with `--fail-on-lookup-errors`. Manual runs need the maintainer's approval, because they contact an external service.
- Model validation command from [AGENTS.md](../AGENTS.md) is clean after step 9.
- The `review-agent` checks the change for architectural conformance (no I/O in `domain`/`application`, adapters only record data), and `code-review` checks correctness, in this order.

## Risks / open questions

Owner: maintainer unless stated.

1. **Exit code `4` vs. reusing `2`.** `2` means "the run was aborted by a data error"; reusing it blurs that, so this plan proposes `4`. This is a public contract (Tier 3).
2. **Precedence.** Violations (`1`) win over incomplete (`4`) in this plan. The alternative is to prefer `4`; I consider that worse, but it is a policy choice.
3. **Flag shape.** A boolean `--fail-on-lookup-errors` mirrors `--fail-on-violations`. A policy option (`--lookup-failure-policy warn|fail`) would leave room for more modes but adds surface now.
4. **Flag with `-D none`.** Proposed: a no-op, since nothing was attempted. Alternative: reject with a usage error (exit 3), which prevents a CI config that gates on nothing. I lean towards the usage error; undecided.
5. **Granularity of "incomplete".** Any failure marks the whole lookup incomplete. A threshold (for example tolerate one failed component) is deliberately not offered.
6. **Secrets and data leaks.** Failure messages now reach the report output, not only stderr. The HTTP layer builds messages from service name, URL and status ([http.clj](../src/sbom_tool/adapter/http.clj)); the `security-agent` should confirm no header, key or query parameter containing one can end up there. GitHub Advisory URLs carry package names; that is the SBOM's own data, but it is new in the report.
7. **Process-global caches.** Resolved by design, see "Cache handling": run-scoped adapter caches that record outcomes, plus a state reset in `initialize-state`. The production CLI runs once per process, so the exposure is tests and the REPL; the in-run part (failed id shared by several purls) is real in production.
8. **Existing consumers.** A consumer that treats the key set of `:all` as fixed will see a new key. Unlikely, but it is why this is Tier 3.
9. **Unverified assumption.** Checked, resolved. Findings:
   - `osv_test.clj` and `deps_dev_test.clj` contain no HTTP mocking and no failure-path tests; they cover mapping and the unsupported-purl shortcut only. Only `github_advisory_test.clj` mocks the HTTP layer (`with-redefs` on `http/execute-json` and `fns/warn`).
   - The same seam works for all three adapters: every request goes through `http/get-json`/`post-json` → `request-json` → `execute-json` (a public var, `[service request]`). `request-json` runs `check-origin!` before it, so test URLs must be real ones on the service host, which the adapters build themselves.
   - `with-redefs` changes the var root, which pool threads see, and `fns/bounded-pmap` is eager (`mapv` over futures, then `.get`), so all calls finish inside the `with-redefs` scope. Redefining `fns/warn` is also visible from the pool threads.
   - Consequence for the plan: no new seam is needed, but the global caches (risk 7) make failure tests order-dependent, which is why the cache change is part of steps 3 and 5.
   - Related to risk 6: the failure message is built by `http/request-failed` from the service, URL and status detail only. Headers (where the API keys go) are not part of it. This supports the decision on risk 6; the planned test for it stays.
   - Not verified: that the suite passes today (`bb test` was not run), and the babashka-specific behavior of the new tests (the GitHub test already runs under it).

## Decisions
1. **Exit code `4` vs. reusing `2`.**: Use exit code `4`.
2. **Precedence.** Violations win.
3. **Flag shape.**: Use `--fail-on-lookup-errors` for now.
4. **Flag with `-D none`.** Usage error
5. **Granularity of "incomplete".**  Accepted
6. **Secrets and data leaks.** Not a problem.
7. **Process-global caches.** run-scoped adapter caches that cache outcomes, no retry of a failed id within a run, state reset in `initialize-state` (see "Cache handling").
8. **Existing consumers.** Not a problem.
9. **Unverified assumption.** Checked, no new test seam needed (see risk 9).


## Implementation notes (2026-12-01)

All steps 1-9 and 5a are implemented on top of `2fce78a` (uncommitted at the time of writing). `bb test`: 127 tests / 525 assertions before, 152 tests / 641 assertions after, 0 failures. Model validation is clean (`:build-problems`, `:unresolved-refs-in-relations`, `:unresolved-refs-in-views` all empty). Offline check with the real launcher: `-r vulnerability-lookup-status -o markdown` prints status "not requested"; `--fail-on-lookup-errors` without a live source exits 3.

Deviations from the plan as written:

- Repository API: besides `record-lookup-failure!` and `lookup-failures`, the state functions are `lookup-source` and `start-vulnerability-run!` (which stores the source and clears `:external-vulnerabilities` and `:lookup-failures`; `initialize-state` calls it before `read-vulnerability-sources`). One function covers steps 1 and 5a.
- The `--fail-on-lookup-errors` usage error is raised in `validate-args` (exit 3), per the decision on risk 4.
- No separate `lookup-incomplete?` function: `dispatch` uses the status map directly.
- With the strict exit, the reason is the exit `:message` and is not printed a second time as a warning; in every other incomplete case the warning is printed once after the report.
- deps.dev records one failure per failed request (a purl can therefore appear in several failure entries); OSV and GitHub Advisory record one per chunk and, for OSV, one per failed record id.
- Test seam: `with-redefs` on `http/execute-json` and `fns/warn` for all three adapters; CLI tests register stand-in live sources for the duration of a test (no network). A test in `http_test.clj` checks that failure messages and data do not contain request credentials (criterion 6).
- Docs: README and `docs-src/usage.md` updated (option, report key, exit code 4, a "Failed lookups" section). `docs/` was not regenerated.
- Model (all Tier 1, `:maturity :proposed`): decision `:sbom-tool.decision/report-lookup-failures`, requirement `:sbom-tool.requirement/lookup-completeness-visible`, their `:implements` relations, and two use case descriptions (`generate-vulnerability-report`, `enforce-policy-gate`).

Not done, and needing the maintainer or another agent:

- **Independent review:** `code-review` and `review-agent` have not run on this change; the author is the same agent that wrote it.
- **Security confirmation (risk 6):** the test shows the HTTP layer's messages carry no credentials; the `security-agent` has not reviewed the new report output.
- **Manual run against a real service** (needs approval, contacts an external service): not done; the failure paths are only tested with mocks.
- **Tier 3 model changes:** accepting the proposed decision and requirement; amending the "known weakness" text of `opt-in-fail-soft-live-lookup` and `failure-policy-by-input-kind`; updating the risk `failed-lookup-looks-like-clean-result` (now mitigated, residual: opt-in only, never-looked-up purls). `separate-exit-codes-per-failure-category` still describes the codes as 0/1/2/3; it needs the same maintainer decision.
- **Release:** the new option, report key and exit code are public contract changes; they belong in the next release notes (`release-agent`).

## Review results (2026-12-01)

Three independent read-only agents reviewed the working tree: a correctness review (`code-review`), an architectural review (`review-agent`) and a security review (`security-agent`). The correctness reviewer did not run the tests or verify its own findings; I checked the two important ones in the code before acting. Tests after the fixes: 157 tests, 673 assertions, 0 failures.

Fixed in code:

- A 404/410 answer was recorded as a failure (deps.dev version and advisory lookups, OSV record lookups), contradicting criterion 5 and the docs: with `--fail-on-lookup-errors` an SBOM with an internal or brand-new package would have exited 4 on every run. `http/not-found?` now classifies 404/410 as a miss; 5xx, 429, timeouts and malformed JSON still count as failures.
- A header value the JDK rejects (for example an API key with a trailing newline) was quoted in the exception message, which now reaches stdout through the failure records. `http.clj` replaces that message with one naming only the header.
- An OSV `querybatch` answer with fewer results than purls was matched by position and silently read as "no vulnerabilities" for the trailing purls, with the status staying `complete`. It is now a recorded failure.

Documented, not changed:

- The warning and `--fail-on-lookup-errors` apply to every `--report` because the lookups run for every report (stated in `usage.md`). Restricting them to vulnerability reports was suggested; I left the behavior and the plan's criterion 4 as they are. It is a maintainer choice.
- Markdown cells are escaped only for `|` and newlines, so a purl or message can carry link or markup injection. This is the already modelled risk `unsanitized-markdown-output`; the new cells inherit it.
- Failure messages (service URL, JDK exception text such as TLS details behind a proxy) now also appear on stdout in the report.
- `complete` means every request returned a parseable answer of the expected shape, not that the answer is right. A failed purl that matches no component gives `incomplete` with "0 component(s)" in the stderr line.
- Not changed, pre-existing: in the GitHub Advisory adapter only `ExceptionInfo` is caught per chunk, so an unexpected response shape can abort the run with exit 2.

Model (applied after the reviews, validation clean): `cli-depends-on-util-functions` added in `code.edn`; dated update notes added to the accepted `separate-exit-codes-per-failure-category`, `opt-in-fail-soft-live-lookup`, `failure-policy-by-input-kind`, `fault-tolerant-lookups`, `stable-exit-codes` and `credentials-only-to-own-service`; the risk `failed-lookup-looks-like-clean-result` updated with the mitigation and its residual risk. The proposed decision `report-lookup-failures` and requirement `lookup-completeness-visible` stay `:maturity :proposed`: accepting them is the maintainer's decision.

## Follow-ups

- Harden `md-escape` in `adapter/report/markdown.clj` (tracked by risk `unsanitized-markdown-output`; a separate, Tier 2/3 change).
- A coverage report for purls that were never looked up (unsupported type, unversioned purl, `-D none`), so "no data" for them is visible too. This is the same honesty gap as the README disclaimer, for the non-failure case.
- Retry with backoff and rate-limit awareness in [http.clj](../src/sbom_tool/adapter/http.clj), to make failures rarer. It does not replace this plan.
- Have the NVD adapter plan record failures through `record-lookup-failure!`.
- Fix the wording of the idea entry in [dev/ideas.md](../ideas.md) ("there are now known additional vulnerabilities" should read "no known ...", "retieved" is misspelled) when linking the plan.
