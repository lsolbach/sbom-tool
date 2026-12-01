(ns sbom-tool.adapter.report.json-test
  (:require [cheshire.core :as json]
            [clojure.test :refer [deftest is testing]]
            [sbom-tool.adapter.report.json]
            [sbom-tool.application.template :as template]))

(deftest template-render-dispatch-test
  (testing "the :json format is registered on the application template port"
    (let [rendered (template/render :json :license-summary {:white 1 :black 0})]
      (is (= {"white" 1 "black" 0} (json/parse-string rendered))))))

(deftest render-report-test
  (testing "serializes keywords (both keys and values) as plain strings"
    (let [rendered (template/render :json :licenses
                                     [{:id "pkg:mit@1" :name "mit-lib" :version "1"
                                       :component-type :library
                                       :licenses [{:license "MIT" :status :white}]}])]
      (is (= [{"id" "pkg:mit@1" "name" "mit-lib" "version" "1"
               "component-type" "library"
               "licenses" [{"license" "MIT" "status" "white"}]}]
             (json/parse-string rendered)))))
  (testing "renders an empty report as an empty JSON array"
    (is (= [] (json/parse-string (template/render :json :licenses [])))))
  (testing "renders the :all bundle as a single JSON object keyed by report name"
    (let [rendered (template/render :json :all
                                     {:license-summary {:white 1}
                                      :vulnerability-summary {:by-severity {} :affected-components 0}})]
      (is (= {"license-summary" {"white" 1}
              "vulnerability-summary" {"by-severity" {} "affected-components" 0}}
             (json/parse-string rendered))))))

(deftest render-vulnerability-lookup-status-test
  (testing "serializes the lookup status with keywords as plain strings"
    (let [rendered (template/render :json :vulnerability-lookup-status
                                    {:source :osv :status :incomplete
                                     :failed-components [{:id "a" :name "a-lib" :version "1" :purl "pkg:npm/a-lib@1" :sources [:cyclonedx]}]
                                     :failures [{:source :osv :purl-count 1 :message "failed"}]})]
      (is (= {"source" "osv" "status" "incomplete"
              "failed-components" [{"id" "a" "name" "a-lib" "version" "1" "purl" "pkg:npm/a-lib@1" "sources" ["cyclonedx"]}]
              "failures" [{"source" "osv" "purl-count" 1 "message" "failed"}]}
             (json/parse-string rendered))))))
