(ns sbom-tool.adapter.ui.cli
  "Commandline interface"
  (:require [clojure.string :as str]
            [clojure.tools.cli :as cli]
            [sbom-tool.application.report :as report]
            [sbom-tool.application.template :as template]
            [sbom-tool.application.repository :as repo]
            [sbom-tool.adapter.ui.errors :as errors]
            ; initialize adapter, required to register the adapter multimethods
            [sbom-tool.adapter.sbom.cdx :as cdx-repo]
            [sbom-tool.adapter.sbom.spdx :as spdx-repo]
            [sbom-tool.adapter.license.spdx :as spdx-license-repo]
            [sbom-tool.adapter.policies :as policy-repo]
            [sbom-tool.adapter.vulnerability.deps-dev :as deps-dev-repo]
            [sbom-tool.adapter.vulnerability.github-advisory :as github-advisory-repo]
            [sbom-tool.adapter.vulnerability.osv :as osv-repo]
            [sbom-tool.adapter.vex.openvex :as openvex-repo]
            [sbom-tool.adapter.report.markdown :as markdown-report]
            [sbom-tool.adapter.report.json :as json-report]
            [sbom-tool.util.functions :as fns])
  (:gen-class))

(def appname "sbom-tool.jar")

(def description
  "Reads SBOMs and reports e.g. licenses.")

(def ^:private all-copyright-reports
  "The copyright reports bundled by `:all-copyrights`. Also folded into
   `:all-license` (copyright is license-adjacent and, like license, present
   in essentially every real SBOM, so it is reported by default rather than
   opted into) -- this bundle exists so copyright reports can be requested
   on their own too."
  (fn []
    {:copyright (report/copyright)
     :missing-copyright (report/missing-copyright)}))

(def ^:private all-license-reports
  "The license reports bundled by `:all-license`."
  (fn []
    (merge {:licenses (report/licenses)
            :license-status-summary (report/license-status-summary)
            :license-summary (report/license-summary)
            :multi-licensed (report/multi-licensed)
            :unidentified-licenses (report/unidentified-licenses)
            :blacklisted-licenses (report/blacklisted-licenses)}
           (all-copyright-reports))))

(def ^:private all-vulnerability-reports
  "The vulnerability reports bundled by `:all-vulnerabilities`. Kept out of
   the `:all-license` default because most SBOMs carry no vulnerability
   data at all, and reporting zero vulnerabilities in that case reads as
   \"scanned, none found\" rather than \"nothing to say\" -- so callers
   must opt into vulnerability reporting explicitly."
  (fn []
    {:vulnerabilities (report/vulnerabilities-by-component)
     :vulnerability-summary (report/vulnerability-summary)
     :blocked-vulnerabilities (report/blocked-vulnerabilities)
     :vulnerability-lookup-status (report/vulnerability-lookup-status)}))

(def reports
  "Map of `--report` keyword to the no-arg report function it invokes.
   `:all-license` bundles every license report (which includes every
   copyright report, see `all-copyright-reports`), `:all-copyrights` bundles
   just the copyright reports, `:all-vulnerabilities` bundles every
   vulnerability report, and `:all` bundles all of them, each keyed the
   same way as this map."
  {:licenses report/licenses
   :license-status-summary report/license-status-summary
   :license-summary report/license-summary
   :multi-licensed report/multi-licensed
   :unidentified-licenses report/unidentified-licenses
   :blacklisted-licenses report/blacklisted-licenses
   :copyright report/copyright
   :missing-copyright report/missing-copyright
   :vulnerabilities report/vulnerabilities-by-component
   :vulnerability-summary report/vulnerability-summary
   :blocked-vulnerabilities report/blocked-vulnerabilities
   :vulnerability-lookup-status report/vulnerability-lookup-status
   :all-license all-license-reports
   :all-copyrights all-copyright-reports
   :all-vulnerabilities all-vulnerability-reports
   :all (fn []
          (merge (all-license-reports) (all-vulnerability-reports)))})

(def cli-opts
  "Commandline options specification."
  [["-I" "--input-path PATH" "Path of the SBOM folder" :default "sboms"]
   ["-l" "--license-policy PATH" "Path of the license policy file"]
   ["-V" "--vulnerability-policy PATH" "Path of the vulnerability policy file"]
   ["-L" "--spdx-license-list PATH" "Path of an SPDX license list JSON file (json/licenses.json from spdx/license-list-data); falls back to the bundled snapshot"]
   ["-s" "--sbom-format FORMAT" "Format of the SBOMs: auto (both), cdx or spdx" :default :auto :parse-fn keyword]
   ["-m" "--merge-unidentified" "Also merge components across documents that carry neither a purl nor a cpe, by name/version alone -- riskier, since unrelated packages can coincidentally share both across ecosystems"]
   ["-D" "--vulnerability-source SOURCE"
    (str "Source for live vulnerability lookups keyed by component purl, one of: "
         (str/join ", " (map name (keys (methods repo/read-vulnerability-sources))))
         " -- none (default) keeps the tool fully offline; deps-dev makes network calls to https://api.deps.dev; github-advisory makes network calls to https://api.github.com; osv makes network calls to https://api.osv.dev")
    :default :none
    :parse-fn keyword
    :validate [(set (keys (methods repo/read-vulnerability-sources)))
               (str "Must be one of: " (str/join ", " (map name (keys (methods repo/read-vulnerability-sources)))))]]
   ["-G" "--github-advisory-api-key-file PATH" "Path of an EDN file providing {:api-key \"...\"} for GitHub Advisory Database API requests -- optional (the endpoint answers unauthenticated requests), falls back to the GITHUB_ADVISORY_API_KEY environment variable; raises the rate limit from 60 to 5000 requests/hour"]
   ["-K" "--osv-api-key-file PATH" "Path of an EDN file providing {:api-key \"...\"} for OSV API requests -- optional, falls back to the OSV_API_KEY environment variable; OSV's public API currently requires neither"]
   ["-X" "--vex-path PATH" "Path of a folder containing OpenVEX documents (*.vex.json) to apply to vulnerability reports -- optional, no VEX is applied unless given"]
   ["-r" "--report REPORT" (str "Report to generate, one of: " (str/join ", " (map name (keys reports))))
    :default :all-license
    :parse-fn keyword
    :validate [(set (keys reports))
               (str "Must be one of: " (str/join ", " (map name (keys reports))))]]
   ["-o" "--output-format FORMAT" "Output format: edn, json or markdown"
    :default :edn
    :parse-fn keyword
    :validate [#{:edn :json :markdown} "Must be one of: edn, json, markdown"]]
   ["-f" "--fail-on-violations" "Exit with status 1 if there are blacklisted licenses or policy-blocked vulnerabilities"]
   [nil "--fail-on-lookup-errors" "Exit with status 4 if a live vulnerability lookup (see --vulnerability-source) failed for some components, so the vulnerability results may be incomplete; requires a --vulnerability-source other than none. Status 1 (--fail-on-violations) takes precedence"]
   ["-d" "--debug" "Print full exception details on failure, for troubleshooting"]
   ["-h" "--help" "Print help"]])

(defn usage-msg
  "Returns a message containing the program usage."
  [name description summary]
  (str/join "\n\n"
            [description
             (str "Usage: java -jar " name " [options].")
             "Options:"
             summary]))

(defn error-msg
  "Returns a message containing the parsing errors."
  [errors]
  (str "The following errors occurred while parsing your command:\n\n"
       (str/join \newline errors)))

(defn exit
  "Exits the process."
  [status msg]
  (println msg)
  (System/exit status))

(def success-exit-code
  "Process exit code for a successful CLI invocation."
  0)

(def policy-violation-exit-code
  "Process exit code for a policy violation (blacklisted licenses or policy-blocked vulnerabilities)."
  1)

(def runtime-error-exit-code
  "Process exit code for a runtime/data error."
  2)

(def lookup-incomplete-exit-code
  "Process exit code for `--fail-on-lookup-errors` when a live vulnerability
   lookup failed for some components, so the vulnerability results may be
   incomplete. Distinct from a policy violation (1), which takes precedence
   when both apply, and from a runtime/data error (2: the run was aborted)."
  4)

(def cli-usage-error-exit-code
  "Process exit code for a CLI usage error (bad/missing arguments, or a
   failed --validate check) -- distinct from both a policy violation (1)
   and a runtime/data error (errors/runtime-error-exit-code, 2)."
  3)

(defn validate-args
  "Validate command line arguments `args` according to the given `cli-opts`.
   Either returns a map indicating the program should exit
   (with an error message and optional success status), or a map
   indicating the options provided."
  [args cli-opts]
  (try
    (let [{:keys [options arguments errors summary]} (cli/parse-opts args cli-opts)]
      (cond
        errors ; errors => exit with description of errors
        {:exit-message (error-msg errors)}
        (:help options) ; help => exit OK with usage summary
        {:exit-message (usage-msg appname description summary) :success true}
        ; a gate on lookup errors without a live lookup would silently gate on nothing
        (and (:fail-on-lookup-errors options) (= :none (:vulnerability-source options)))
        {:exit-message (error-msg ["--fail-on-lookup-errors requires --vulnerability-source other than none: without a live lookup there is nothing that can fail."])}
        (= 0 (count arguments)) ; no args
        {:options options}
        (seq options)
        {:options options}
        :else ; failed custom validation => exit with usage summary
        {:exit-message (usage-msg appname description summary)}))
    (catch Exception e
      {:exit-message (str "Error validating the CLI arguments " args ".\n" (ex-message e))})))

(defn initialize-state
  "Initialize the program state."
  [options]
  ; TODO use destructuring
  (swap! repo/state assoc :merge-unidentified? (:merge-unidentified options))
  (repo/read-sboms options (:input-path options))
  (repo/read-policies options (:license-policy options))
  (repo/read-vulnerability-policies options (:vulnerability-policy options))
  (swap! repo/state assoc :spdx-licenses
         (spdx-license-repo/read-license-list (:spdx-license-list options)))
  ; clears the data and failures of an earlier run in this process first
  (repo/start-vulnerability-run! (:vulnerability-source options))
  (repo/read-vulnerability-sources options (:vulnerability-source options))
  (swap! repo/state assoc :vex-statements
         (openvex-repo/read-vex-statements (:vex-path options))))

(defn violations?
  "Returns true if there are any blacklisted licenses or policy-blocked
   vulnerabilities across the SBOMs, given the currently loaded policies."
  []
  (or (seq (report/blacklisted-licenses))
      (seq (report/blocked-vulnerabilities))))

(defn dispatch
  "Dispatch on options: prints the requested `--report`, defaulting to
   `all-license`, rendered in the requested `--output-format` (`:edn`,
   printed as-is, or `:json`/`:markdown`, rendered via `template/render`).
   Returns `{:exit-code 1}` when `--fail-on-violations` is set and
   `violations?` is true; else `{:exit-code 4 :message ...}` when
   `--fail-on-lookup-errors` is set and a live vulnerability lookup failed
   (see `report/vulnerability-lookup-status`); `nil` otherwise -- never
   exits the process itself, so callers (`run`, and tests exercising it
   directly) decide what to do with that result. A failed lookup is
   fail-soft, so without `--fail-on-lookup-errors` it only warns on stderr,
   once, after the report."
  [options]
  (let [report-key (:report options)
        report-fn (get reports report-key all-license-reports)
        data (report-fn)
        output-format (:output-format options)]
    (if (= :edn output-format)
      (println data)
      (println (template/render output-format report-key data))))
  (let [lookup-status (report/vulnerability-lookup-status)
        incomplete? (= :incomplete (:status lookup-status))
        message (when incomplete?
                  (str "Vulnerability lookup incomplete for "
                       (count (:failed-components lookup-status))
                       " component(s): the vulnerability results may be missing vulnerabilities"
                       " (see the vulnerability-lookup-status report)."))
        violation? (and (:fail-on-violations options) (violations?))
        strict-exit? (and (:fail-on-lookup-errors options) incomplete? (not violation?))]
    ; the strict exit carries the message itself, every other outcome warns
    (when (and incomplete? (not strict-exit?))
      (fns/warn message))
    (cond
      violation? {:exit-code policy-violation-exit-code}
      strict-exit? {:exit-code lookup-incomplete-exit-code :message message})))

(defn handle
  "Initialize the state and handle the options."
  [options]
  (initialize-state options)
  (dispatch options))

(defn run
  "Initializes state and dispatches the requested report for `options`.
   Returns `nil` on success (having already printed the report and found
   no `--fail-on-violations` exit condition), `{:exit-code 1}` when
   `--fail-on-violations` found violations, or
   `{:exit-code 2 :message \"...\"}` for a runtime/data error encountered
   while reading SBOMs/policies or rendering the report -- with the full
   exception chain appended to `:message` when `(:debug options)` is set.
   Never calls `System/exit` itself, so it can be exercised directly from
   tests without killing the test process."
  [options]
  (try
    (handle options)
    (catch clojure.lang.ExceptionInfo e
      {:exit-code runtime-error-exit-code
       :message (cond-> (errors/friendly-message e)
                  (:debug options) (str "\n\n" (errors/debug-details e)))})
    (catch Exception e
      {:exit-code runtime-error-exit-code
       :message (cond-> (str "An unexpected error occurred: " (ex-message e))
                  (:debug options) (str "\n\n" (errors/debug-details e)))})))

(defn -main
  "Main function as CLI entry point."
  [& args]
  (let [{:keys [options exit-message success]} (validate-args args cli-opts)]
    (if exit-message
      ; a CLI usage error, or --help: print and exit without running anything
      (exit (if success success-exit-code cli-usage-error-exit-code) exit-message)
      ; run the requested report, printing any error to stderr
      (let [{:keys [exit-code message]} (run options)]
        (when message
          (binding [*out* *err*] (println message)))
        (System/exit (or exit-code 0))))))

(comment
  (-main "--help")
  ;
  )
