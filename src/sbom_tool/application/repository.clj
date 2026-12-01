(ns sbom-tool.application.repository
  (:require [sbom-tool.domain.component :as component]
            [sbom-tool.domain.sbom :as sbom]))

(def state (atom {}))

(defn policies
  "Returns the policies."
  []
  (:policies @state))

(defn sboms
  "Returns the SBOMs."
  []
  (:sboms @state))

(defn components
  "Returns the set of components for the SBOMs"
  []
  (->> (sboms)
       (mapcat ::sbom/components)
       (into #{})))

(defn sbom-components
  "Returns [sbom component] pairs for every component across all SBOMs, one
   pair per SBOM the component appears in. Unlike `components`, this does not
   deduplicate across SBOMs, so a component stays paired with the SBOM whose
   `::sbom/vulnerabilities` it can be resolved against."
  []
  (for [sbom (sboms)
        component (::sbom/components sbom)]
    [sbom component]))

(defn merge-unidentified?
  "Returns whether `consolidated-components` is allowed to merge
   components that carry neither a `::purl` nor a `::cpe` across
   documents by their `[name version]` alone -- disabled unless the CLI's
   `--merge-unidentified` flag set it in `state`, since that fallback
   identity is a heuristic: unrelated packages coincidentally sharing a
   name and version (plausible across ecosystems) would be wrongly
   merged."
  []
  (boolean (:merge-unidentified? @state)))

(defn consolidated-components
  "Returns one consolidated `::sbom/component` per real-world package
   across all SBOMs, merging every source document's contribution to it
   (see `sbom-tool.domain.component/merge-components`) -- e.g. a library
   described by both a CycloneDX and an SPDX file becomes a single entry
   carrying both documents' data. Each merged component carries an
   `:origins` key: a vector of `{:sbom sbom :component-id id}` maps, one
   per source document it was assembled from, since `::sbom/affected`
   vulnerability ids are only meaningful within their own document (see
   `sbom-components`) and so cannot be resolved directly against the
   merged component's own id. Components without a `::purl`/`::cpe` are
   only merged across documents by name/version when `merge-unidentified?`
   allows it; otherwise each stays its own, unmerged entry."
  []
  (let [merge-unidentified (merge-unidentified?)]
    (->> (sbom-components)
         (group-by (fn [[_ component]] (component/component-identity component merge-unidentified)))
         (mapv (fn [[_ pairs]]
                 (let [origins (mapv (fn [[sbom component]]
                                        {:sbom sbom :component-id (::sbom/id component)})
                                      pairs)]
                   (assoc (component/merge-components (map second pairs))
                          :origins origins)))))))

(defn external-vulnerabilities
  "Returns the vulnerabilities loaded from an external vulnerability
   database adapter (e.g. `sbom-tool.adapter.vulnerability.deps-dev`, see
   `read-vulnerability-sources`): a map of purl string to a vector of
   canonical `::sbom/vulnerability` records, one entry per distinct purl
   looked up across `consolidated-components`. Empty (`nil`) unless
   `--vulnerability-source` opted into one."
  []
  (:external-vulnerabilities @state))

(defn lookup-source
  "Returns the live vulnerability source the current run was started with
   (`:none` when none was selected), or nil before a run has been
   initialized."
  []
  (:vulnerability-source @state))

(defn lookup-failures
  "Returns the live vulnerability lookup failures recorded in this run (see
   `record-lookup-failure!`): a vector of `{:source :purls :message}` maps,
   empty when nothing failed or no live source was used."
  []
  (vec (:lookup-failures @state)))

(defn record-lookup-failure!
  "Records that a live vulnerability lookup failed: `failure` is
   `{:source kw, :purls #{purl-str ...}, :message str}`, where `:purls` are
   the purls whose result is unreliable because of it. A failed lookup stays
   fail-soft (the run continues), but without this record it would be
   indistinguishable from \"no vulnerabilities found\" (see
   `sbom-tool.application.report/vulnerability-lookup-status`). Atom-safe, so
   adapters may call it from `bounded-pmap` threads."
  [failure]
  (swap! state update :lookup-failures (fnil conj []) failure)
  nil)

(defn start-vulnerability-run!
  "Starts a vulnerability lookup run for `source`: remembers it and clears
   the external vulnerabilities and lookup failures of any earlier run, so
   a run with `:none` can never show data from a previous run in the same
   process."
  [source]
  (swap! state assoc
         :vulnerability-source source
         :external-vulnerabilities nil
         :lookup-failures [])
  nil)

(defn vulnerabilities
  "Returns the set of distinct vulnerabilities across all SBOMs, unioned
   with any loaded `external-vulnerabilities`."
  []
  (into (->> (sboms)
             (mapcat ::sbom/vulnerabilities)
             (into #{}))
        (mapcat val (external-vulnerabilities))))

(defn vulnerability-policies
  "Returns the vulnerability policy."
  []
  (:vulnerability-policies @state))

(defn vex-statements
  "Returns the loaded VEX statements (see
   `sbom-tool.adapter.vex.openvex/read-vex-statements`), or nil if
   `--vex-path` was not given -- callers treat that the same as no matching
   statements at all."
  []
  (:vex-statements @state))

(defn spdx-licenses
  "Returns the loaded SPDX license list (a map of license id to
   `{:name :deprecated? :osi-approved?}`, see
   `sbom-tool.adapter.license.spdx/read-license-list`), or nil if none has
   been loaded -- callers that resolve names against it (see
   `sbom-tool.domain.license/spdx-license-name`) treat that the same as
   an empty list, resolving nothing."
  []
  (:spdx-licenses @state))

(defn policy-source
  "Return the SBOM format from options."
  ([options]
   ;(:license-policy-file options)
   :file
   )
  ([options & _]
   ;(:license-policy-file options)
   :file
   ))

(defn sbom-format
  "Return the SBOM format from options: `:cdx`, `:spdx`, or `:auto` to read
   every CycloneDX and SPDX file under the path in one call."
  ([options]
   (:sbom-format options))
  ([options _]
   (:sbom-format options)))

(defn vulnerability-policy-source
  "Return the vulnerability policy source from options."
  ([_options]
   :file)
  ([_options & _]
   :file))

(defn vulnerability-source
  "Return the vulnerability source from options: `:none` (default, no live
   lookups against an external vulnerability database) or `:deps-dev`."
  ([options]
   (:vulnerability-source options))
  ([options & _]
   (:vulnerability-source options)))

(defmulti read-policies
  "Reads the SBOMs"
  policy-source)

(defmulti read-vulnerability-policies
  "Reads the vulnerability policy."
  vulnerability-policy-source)

(defmulti read-sboms
  "Reads the SBOMs"
  sbom-format)

(defmulti read-vulnerability-sources
  "Reads external vulnerability data (e.g. live deps.dev lookups) per
   `vulnerability-source`, populating `:external-vulnerabilities` in
   `state`. `:none` is a no-op -- the default, so the tool stays fully
   offline unless a source is explicitly opted into."
  vulnerability-source)

(defmethod read-vulnerability-sources :none
  [_options _source]
  nil)

;; Reads every CycloneDX and SPDX file under `path`, accumulating both into
;; `:sboms` (each format's `read-sboms` method appends rather than
;; replaces, see the `:cdx`/`:spdx` methods).
(defmethod read-sboms :auto
  [options path]
  (read-sboms (assoc options :sbom-format :cdx) path)
  (read-sboms (assoc options :sbom-format :spdx) path))

