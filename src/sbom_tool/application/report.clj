(ns sbom-tool.application.report
  (:require [sbom-tool.application.repository :as repo]
            [sbom-tool.domain.component :as component]
            [sbom-tool.domain.license :as license]
            [sbom-tool.domain.sbom :as sbom]
            [sbom-tool.domain.vex :as vex]
            [sbom-tool.domain.vulnerability :as vulnerability]))

(defn- with-provenance
  "Adds provenance to a component-based report `entry`: `:sources`, the
   source document formats `component` was consolidated from, and, when
   present, `:conflicts` -- the scalar fields its source documents
   disagreed on (see `sbom-tool.domain.component/merge-components`)."
  [component entry]
  (cond-> (assoc entry :sources (component/origin-sources component))
    (:conflicts component) (assoc :conflicts (:conflicts component))))

(defn licenses
  "Returns the license report for all consolidated components (one per
   real-world package, merging every source document's contribution --
   see `sbom-tool.application.repository/consolidated-components`): each
   entry's id, name, version, type and its licenses with their
   whitelist/blacklist status (:white, :black or :grey) and, when
   resolvable, their SPDX-canonical `:name`, plus `:sources` and, when the
   source documents disagreed, `:conflicts`."
  []
  (let [policies (repo/policies)
        spdx-licenses (repo/spdx-licenses)]
    (mapv (fn [component]
            (with-provenance component (license/component-report policies spdx-licenses component)))
          (repo/consolidated-components))))

(defn copyright
  "Returns the copyright report for all consolidated components: each
   entry's id, name, version and type, plus its resolved copyright notice
   (nil if no source document asserted one), `:sources` and, when the
   source documents disagreed, `:conflicts`."
  []
  (mapv (fn [component]
          (with-provenance component
            {:id (::sbom/id component)
             :name (::sbom/name component)
             :version (::sbom/version component)
             :component-type (::sbom/component-type component)
             :copyright (::sbom/copyright component)}))
        (repo/consolidated-components)))

(defn missing-copyright
  "Returns the copyright report entries (see `copyright`) for components
   that have no copyright notice asserted by any source document."
  []
  (filterv (comp nil? :copyright) (copyright)))

(defn multi-licensed
  "Returns the consolidated components that are multi-licensed, i.e. that
   have more than one license choice -- either because their declared/
   concluded/from-files licenses disagree, or because a license
   expression offers multiple alternatives via the disjunctive OR
   operator -- together with the distinct choices. Each choice is the set
   of `license/license-entry`s (same shape as `licenses`' per-license
   entries) that must be satisfied together, which is more than one entry
   when licenses are combined via the conjunctive AND operator."
  []
  (let [policies (repo/policies)
        spdx-licenses (repo/spdx-licenses)]
    (->> (repo/consolidated-components)
         (keep (fn [component]
                 (let [choices (license/component-license-choices component)]
                   (when (> (count choices) 1)
                     (let [policy (license/policy-for policies (::sbom/component-type component))]
                       (with-provenance component
                         {:id (::sbom/id component)
                          :name (::sbom/name component)
                          :version (::sbom/version component)
                          :licenses (into #{}
                                          (map (fn [choice]
                                                 (into #{}
                                                       (map (partial license/license-entry policy spdx-licenses))
                                                       choice)))
                                          choices)}))))))
         vec)))

(defn license-status-summary
  "Returns the count of licenses per policy status (:white, :black, :grey)
   across all components."
  []
  (->> (licenses)
       (mapcat :licenses)
       (map :status)
       frequencies))

(defn license-summary
  "Returns the count of components using each license (by license id)
   across all components. Components with no license id at all -- the
   synthetic `:proprietary`/`:no-license` entry `license/component-report`
   returns for a component with no licenses, see `licenses` -- are excluded
   rather than counted under a spurious `nil` bucket."
  []
  (->> (licenses)
       (mapcat :licenses)
       (keep :license-id)
       frequencies))

(defn blacklisted-licenses
  "Returns the license report entries (see `licenses`) for components that
   have at least one blacklisted (`:black`) license."
  []
  (->> (licenses)
       (filterv (fn [component]
                  (some #(= :black (:status %)) (:licenses component))))))

(defn unidentified-licenses
  "Returns the components that either have no license information at all,
   or whose licenses could not be resolved to a standard SPDX license
   identifier (free-text license names, or custom LicenseRef- ids), or that
   the license policy declares `:proprietary` or `:reviewed` (see
   `license/proprietary?`/`license/reviewed?`) -- checked ahead of the
   other two so a policy-declared component is reported as such even if it
   also carries stray unresolved license text. For an unidentified-license
   or reviewed-with-license-text entry, each license is a
   `license/license-entry` (same shape as `licenses`' per-license entries)
   plus its `:url`, if any, so free-text names like \"Unknown - See URL\"
   remain traceable to the license terms they refer to."
  []
  (let [policies (repo/policies)
        spdx-licenses (repo/spdx-licenses)]
    (->> (repo/consolidated-components)
         (keep (fn [component]
                 (let [licenses (license/component-licenses component)
                       policy (license/policy-for policies (::sbom/component-type component))
                       base {:id (::sbom/id component)
                             :name (::sbom/name component)
                             :version (::sbom/version component)}]
                   (cond
                     (license/proprietary? (:proprietary policies) component)
                     (with-provenance component (assoc base :reason :proprietary))

                     (license/reviewed? (:reviewed policies) component)
                     (with-provenance component
                       (cond-> (assoc base :reason :reviewed)
                         (seq licenses)
                         (assoc :licenses
                                (into #{}
                                      (map (fn [lic]
                                             (assoc (license/license-entry
                                                     policy spdx-licenses (license/license-identifier lic))
                                                    :url (license/license-url lic))))
                                      licenses))))

                     (empty? licenses)
                     (with-provenance component (assoc base :reason :no-license))

                     (not-any? license/spdx-identifiable? licenses)
                     (with-provenance component
                       (assoc base
                              :reason :unidentified-license
                              :licenses (into #{}
                                              (map (fn [lic]
                                                     (assoc (license/license-entry
                                                             policy spdx-licenses (license/license-identifier lic))
                                                            :url (license/license-url lic))))
                                              licenses)))))))
         vec)))

(defn vulnerabilities-by-component
  "Returns the vulnerability report for every consolidated component that
   has at least one vulnerability (resolved against every source document
   it was assembled from, plus any loaded `repo/external-vulnerabilities`,
   see `sbom-tool.domain.vulnerability/consolidated-component-
   vulnerabilities`): its id, name, version, type, `:sources`, and its
   vulnerabilities with their policy status (:ok, :blocked, :accepted, or,
   when a loaded `repo/vex-statements` VEX statement exempts it,
   :not-affected/:fixed -- see `sbom-tool.domain.vulnerability/
   vulnerability-entries`), sorted by severity, most severe first."
  []
  (let [policy (repo/vulnerability-policies)
        external-vulnerabilities (repo/external-vulnerabilities)
        vex-statements (repo/vex-statements)]
    (->> (repo/consolidated-components)
         (keep (fn [component]
                 (let [report (vulnerability/consolidated-component-report
                               policy component external-vulnerabilities vex-statements)]
                   (when (seq (:vulnerabilities report))
                     (with-provenance component
                       (update report :vulnerabilities
                               (partial sort-by
                                        (comp #(get vulnerability/severity-rank % -1) :severity)
                                        >)))))))
         vec)))

(defn vulnerability-summary
  "Returns the count of distinct vulnerabilities per severity across all
   SBOMs, plus the count of distinct components affected by at least one
   vulnerability."
  []
  {:by-severity (->> (repo/vulnerabilities)
                     (map ::sbom/severity)
                     frequencies)
   :affected-components (count (vulnerabilities-by-component))})

(defn vulnerability-lookup-status
  "Returns whether the live vulnerability lookup of this run is complete, so
   that a failed lookup can be told apart from \"no vulnerabilities found\"
   (live lookups are fail-soft: a failure only warns and resolves to no
   vulnerabilities, see `repo/record-lookup-failure!`):

   * `:status` is `:not-requested` when no live source was selected (nothing
     was attempted), `:complete` when every request succeeded, or
     `:incomplete` when at least one failed;
   * `:source` is the selected live source (`:none` if none);
   * `:failed-components` are the consolidated components (id, name, version,
     `:purl`, `:sources`) whose purl a failure covers, i.e. components whose
     live results cannot be trusted;
   * `:failures` is one `{:source :purl-count :message}` entry per recorded
     failure, for diagnosis.

   Vulnerabilities embedded in the SBOMs are not affected by a failed lookup;
   `:incomplete` only qualifies the live supplement."
  []
  (let [source (or (repo/lookup-source) :none)
        failures (repo/lookup-failures)]
    (cond
      (= :none source)
      {:source :none :status :not-requested :failed-components [] :failures []}

      (empty? failures)
      {:source source :status :complete :failed-components [] :failures []}

      :else
      (let [failed-purls (into #{} (mapcat :purls) failures)]
        {:source source
         :status :incomplete
         :failed-components
         (->> (repo/consolidated-components)
              (keep (fn [component]
                      (let [purl (get-in component [::sbom/identifiers ::sbom/purl])]
                        (when (contains? failed-purls purl)
                          (with-provenance component
                            {:id (::sbom/id component)
                             :name (::sbom/name component)
                             :version (::sbom/version component)
                             :purl purl})))))
              (sort-by (juxt :name :version))
              vec)
         :failures
         (->> failures
              (map (fn [{:keys [source purls message]}]
                     {:source source :purl-count (count purls) :message message}))
              (sort-by (juxt (comp name :source) :message))
              vec)}))))

(defn- vex-exempted-ids
  "Returns the vulnerability ids that a loaded `repo/vex-statements` VEX
   statement exempts (see `sbom-tool.domain.vex/exempted?`) for **every**
   consolidated component they affect (see `vulnerabilities-by-component`) --
   a vulnerability exempted for only some of the components it affects is
   not included here, since it remains a real risk to the others. This lets
   `blocked-vulnerabilities`, which has no per-component/purl context of its
   own, still honor VEX exemptions without resolving `::sbom/affected`
   component ids back to purls itself."
  []
  (->> (vulnerabilities-by-component)
       (mapcat :vulnerabilities)
       (group-by :id)
       (keep (fn [[id entries]] (when (every? (comp vex/exempted? :vex) entries) id)))
       (into #{})))

(defn blocked-vulnerabilities
  "Returns the vulnerabilities across all SBOMs whose status is `:blocked`
   under the configured vulnerability policy, i.e. at or above the policy's
   `:max-severity` and not in its `:ignored` accepted-risk set -- excluding
   any id that a loaded `repo/vex-statements` VEX statement exempts for
   every consolidated component it affects (see `vex-exempted-ids`)."
  []
  (let [policy (repo/vulnerability-policies)
        exempted (vex-exempted-ids)]
    (->> (repo/vulnerabilities)
         (remove #(contains? exempted (::sbom/id %)))
         (filter #(= :blocked (vulnerability/vulnerability-status policy %)))
         (mapv (fn [v] {:id (::sbom/id v)
                        :severity (::sbom/severity v)
                        :description (::sbom/description v)
                        :source (::sbom/source v)
                        :affected (::sbom/affected v)})))))
