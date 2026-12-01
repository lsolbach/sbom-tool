(ns sbom-tool.adapter.ui.cli-test
  (:require [clojure.string :as string]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [sbom-tool.adapter.ui.cli :as cli]
            [sbom-tool.application.repository :as repo]))

(use-fixtures :each
  (fn [test-fn]
    (reset! repo/state {})
    (test-fn)
    (reset! repo/state {})))

(def ^:private base-options
  "A full options map as `validate-args` would produce it, pointed at the
   shared SBOM fixtures and the bundled default policies."
  {:input-path "test/resources/sboms"
   :sbom-format :auto
   :license-policy nil
   :vulnerability-policy nil
   :vulnerability-source :none
   :vex-path nil
   :merge-unidentified false
   :report :all-license
   :output-format :edn
   :fail-on-violations false
   :debug false})

(deftest cli-usage-error-exit-code-test
  (testing "the CLI usage error exit code is distinct from the policy violation (1) and runtime error (2) codes"
    (is (= 3 cli/cli-usage-error-exit-code))))

(deftest validate-args-bad-flag-test
  (testing "an unknown flag is reported as a non-success exit message"
    (let [{:keys [exit-message success]} (cli/validate-args ["--no-such-flag"] cli/cli-opts)]
      (is (some? exit-message))
      (is (not success)))))

(deftest validate-args-help-test
  (testing "--help is reported as a successful exit message"
    (let [{:keys [exit-message success]} (cli/validate-args ["--help"] cli/cli-opts)]
      (is (some? exit-message))
      (is (true? success)))))

(deftest run-happy-path-test
  (testing "a successful run prints the report and returns nil"
    (is (nil? (cli/run base-options)))))

(deftest run-missing-policy-file-test
  (testing "a missing --license-policy file is reported at exit code 2, not thrown"
    (let [{:keys [exit-code message]} (cli/run (assoc base-options
                                                       :license-policy "test/resources/policies/no-such-file.edn"))]
      (is (= 2 exit-code))
      (is (string/includes? message "no-such-file.edn")))))

(deftest run-malformed-policy-file-test
  (testing "a syntactically broken --license-policy file is reported at exit code 2"
    (let [{:keys [exit-code message]} (cli/run (assoc base-options
                                                       :license-policy "test/resources/policies/broken.edn"))]
      (is (= 2 exit-code))
      (is (string/includes? message "not valid EDN")))))

(deftest run-debug-appends-cause-chain-test
  (testing "--debug appends the exception's cause chain on top of the friendly message"
    (let [{:keys [message]} (cli/run (assoc base-options
                                             :license-policy "test/resources/policies/no-such-file.edn"
                                             :debug true))]
      (is (string/includes? message "Caused by")))))

(deftest run-spdx-license-list-test
  (testing "an overriding --spdx-license-list is loaded and used to enrich license entries"
    (is (nil? (cli/run (assoc base-options
                               :spdx-license-list "test/resources/spdx/sample-license-list.json")))))
  (testing "a missing --spdx-license-list file is reported at exit code 2, not thrown"
    (let [{:keys [exit-code message]} (cli/run (assoc base-options
                                                       :spdx-license-list "test/resources/spdx/no-such-file.json"))]
      (is (= 2 exit-code))
      (is (string/includes? message "no-such-file.json")))))

(deftest run-fail-on-violations-test
  (testing "--fail-on-violations exits 1 when a blocked vulnerability is found"
    (let [{:keys [exit-code]} (cli/run (assoc base-options
                                               :vulnerability-policy "example-vulnerability-policy.edn"
                                               :fail-on-violations true))]
      (is (= 1 exit-code)))))

(deftest run-copyright-report-test
  (testing "--report copyright runs without error"
    (is (nil? (cli/run (assoc base-options :report :copyright)))))
  (testing "--report missing-copyright runs without error"
    (is (nil? (cli/run (assoc base-options :report :missing-copyright))))))

(deftest all-license-bundle-includes-copyright-test
  (testing "the :all-license bundle includes both new copyright reports"
    (cli/initialize-state base-options)
    (let [bundle ((:all-license cli/reports))]
      (is (contains? bundle :copyright))
      (is (contains? bundle :missing-copyright)))))

(deftest all-copyrights-bundle-test
  (testing "the :all-copyrights bundle contains just the copyright reports"
    (cli/initialize-state base-options)
    (let [bundle ((:all-copyrights cli/reports))]
      (is (= #{:copyright :missing-copyright} (set (keys bundle))))))
  (testing "--report all-copyrights runs without error"
    (is (nil? (cli/run (assoc base-options :report :all-copyrights))))))

;; Failed live vulnerability lookups -- fail-soft, but visible

(def ^:private failing-source
  "A stand-in live source that records one failed lookup for foo's purl and
   returns no vulnerabilities, like an adapter whose request failed."
  :test-failing)

(def ^:private clean-source :test-clean)

(defn- with-test-sources
  "Registers stand-in live sources for the duration of `f`, so the real run
   path (`run` -> `initialize-state` -> `read-vulnerability-sources`) is
   exercised without any network call."
  [f]
  (.addMethod ^clojure.lang.MultiFn repo/read-vulnerability-sources failing-source
              (fn [_options _source]
                (repo/record-lookup-failure! {:source failing-source
                                              :purls #{"pkg:generic/foo@1.0"}
                                              :message "stand-in request failed"})
                (swap! repo/state assoc :external-vulnerabilities {"pkg:generic/foo@1.0" []})))
  (.addMethod ^clojure.lang.MultiFn repo/read-vulnerability-sources clean-source
              (fn [_options _source]
                (swap! repo/state assoc :external-vulnerabilities {"pkg:generic/foo@1.0" []})))
  (try (f)
       (finally
         (remove-method repo/read-vulnerability-sources failing-source)
         (remove-method repo/read-vulnerability-sources clean-source))))

(defn- run-capturing-stderr
  "Runs `options` and returns `[result stderr-text]`."
  [options]
  (let [err (java.io.StringWriter.)
        result (binding [*err* err] (cli/run options))]
    [result (str err)]))

(deftest lookup-incomplete-exit-code-test
  (testing "the lookup-incomplete exit code is distinct from 1 (violations), 2 (runtime) and 3 (usage)"
    (is (= 4 cli/lookup-incomplete-exit-code))))

(deftest lookup-status-report-test
  (with-test-sources
    (fn []
      (testing "the status report is part of the :all-vulnerabilities and :all bundles and of --report"
        (is (contains? cli/reports :vulnerability-lookup-status))
        (cli/initialize-state (assoc base-options :vulnerability-source failing-source))
        (is (contains? ((:all-vulnerabilities cli/reports)) :vulnerability-lookup-status))
        (is (contains? ((:all cli/reports)) :vulnerability-lookup-status)))
      (testing "a failed lookup is shown as incomplete, naming the component"
        (cli/initialize-state (assoc base-options :vulnerability-source failing-source))
        (let [status ((:vulnerability-lookup-status cli/reports))]
          (is (= :incomplete (:status status)))
          (is (= ["foo"] (mapv :name (:failed-components status))))))
      (testing "a lookup without failures is shown as complete"
        (cli/initialize-state (assoc base-options :vulnerability-source clean-source))
        (is (= :complete (:status ((:vulnerability-lookup-status cli/reports))))))
      (testing "without a live source it is not requested"
        (cli/initialize-state base-options)
        (is (= :not-requested (:status ((:vulnerability-lookup-status cli/reports)))))))))

(deftest run-stderr-warning-on-incomplete-lookup-test
  (with-test-sources
    (fn []
      (testing "an incomplete lookup stays fail-soft (no exit code) but warns on stderr"
        (let [[result stderr] (run-capturing-stderr (assoc base-options :vulnerability-source failing-source))]
          (is (nil? result))
          (is (string/includes? stderr "Vulnerability lookup incomplete for 1 component(s)"))))
      (testing "a complete lookup does not warn"
        (let [[result stderr] (run-capturing-stderr (assoc base-options :vulnerability-source clean-source))]
          (is (nil? result))
          (is (not (string/includes? stderr "incomplete")))))
      (testing "no live lookup does not warn"
        (let [[result stderr] (run-capturing-stderr base-options)]
          (is (nil? result))
          (is (not (string/includes? stderr "incomplete"))))))))

(deftest run-fail-on-lookup-errors-test
  (with-test-sources
    (fn []
      (testing "--fail-on-lookup-errors exits 4 with the reason when the lookup was incomplete"
        (let [[{:keys [exit-code message]} stderr]
              (run-capturing-stderr (assoc base-options :vulnerability-source failing-source :fail-on-lookup-errors true))]
          (is (= 4 exit-code))
          (is (string/includes? message "Vulnerability lookup incomplete for 1 component(s)"))
          (is (not (string/includes? stderr "incomplete")) "the reason is not printed twice")))
      (testing "--fail-on-lookup-errors does nothing when the lookup was complete"
        (is (nil? (cli/run (assoc base-options :vulnerability-source clean-source :fail-on-lookup-errors true)))))
      (testing "without the flag an incomplete lookup does not change the exit code"
        (is (nil? (cli/run (assoc base-options :vulnerability-source failing-source)))))
      (testing "a policy violation takes precedence over an incomplete lookup (exit 1, still warned about)"
        (let [[{:keys [exit-code message]} stderr]
              (run-capturing-stderr (assoc base-options
                                           :vulnerability-source failing-source
                                           :vulnerability-policy "example-vulnerability-policy.edn"
                                           :fail-on-violations true
                                           :fail-on-lookup-errors true))]
          (is (= 1 exit-code))
          (is (nil? message))
          (is (string/includes? stderr "Vulnerability lookup incomplete")))))))

(deftest run-resets-lookup-state-between-runs-test
  (with-test-sources
    (fn []
      (testing "a run without a live source shows nothing of an earlier run with one"
        (cli/run (assoc base-options :vulnerability-source failing-source))
        (cli/run base-options)
        (is (= :not-requested (:status ((:vulnerability-lookup-status cli/reports)))))
        (is (nil? (repo/external-vulnerabilities)))
        (is (= [] (repo/lookup-failures)))))))

(deftest validate-args-fail-on-lookup-errors-test
  (testing "--fail-on-lookup-errors without a live source is a usage error (exit message, not success)"
    (let [{:keys [exit-message success options]} (cli/validate-args ["--fail-on-lookup-errors"] cli/cli-opts)]
      (is (string/includes? exit-message "--fail-on-lookup-errors requires --vulnerability-source"))
      (is (not success))
      (is (nil? options))))
  (testing "with an explicit -D none it is a usage error as well"
    (is (some? (:exit-message (cli/validate-args ["-D" "none" "--fail-on-lookup-errors"] cli/cli-opts)))))
  (testing "with a live source it is accepted"
    (let [{:keys [options exit-message]} (cli/validate-args ["-D" "osv" "--fail-on-lookup-errors"] cli/cli-opts)]
      (is (nil? exit-message))
      (is (true? (:fail-on-lookup-errors options)))))
  (testing "it is off by default"
    (is (nil? (:fail-on-lookup-errors (:options (cli/validate-args ["-D" "osv"] cli/cli-opts)))))))
