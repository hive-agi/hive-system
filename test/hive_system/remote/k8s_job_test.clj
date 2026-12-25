(ns hive-system.remote.k8s-job-test
  "The worker-creating k8s IHostProvider over a stub cluster. No kubectl runs."
  (:require [clojure.data.json :as json]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [hive-dsl.result :as r]
            [hive-system.protocols :as proto]
            [hive-system.remote.k8s :as k8s]
            [hive-system.remote.k8s-job :as job]
            [hive-system.remote.ports :as ports]))

;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW) <pedrogbranquinho@gmail.com>
;;
;; SPDX-License-Identifier: MIT

(def ^:private spec
  {:namespace "hive-workers" :name "ling-a1" :image "reg/toolchain@sha256:ab"
   :ttl-ms 90500 :cpu "2" :memory "3Gi" :context "admin@blw"})

(defn- verb
  "What a kubectl argv asks for: :create, :pods, :events, :delete or :exec."
  [argv]
  (let [has? (set argv)]
    (cond (has? "create") :create
          (has? "delete") :delete
          (has? "events") :events
          (has? "exec")   :exec
          (has? "pods")   :pods)))

(defn- cluster
  "{:shell :calls} answering each verb from `answers`: a string (stdout, exit
   0), an int (that exit), or a vector of them consumed one per call, the last
   one repeating."
  [answers]
  (let [calls (atom [])
        left  (atom answers)
        next! (fn [v]
                (let [a (get @left v "")]
                  (if (vector? a)
                    (do (when (next a) (swap! left update v subvec 1)) (first a))
                    a)))]
    {:calls calls
     :shell (reify proto/IShell
              (shell-exec! [_ argv opts]
                (swap! calls conj {:verb (verb argv) :argv argv :in (:in opts)})
                (let [a (next! (verb argv))]
                  (cond (r/err? a) a
                        (int? a)   (r/ok {:exit a :stdout "" :stderr "boom"})
                        :else      (r/ok {:exit 0 :stdout a :stderr ""}))))
              (shell-env [_] {})
              (shell-which [_ p] (r/ok {:path p})))}))

(defn- provider
  [{:keys [shell]} & [sleep!]]
  (job/k8s-job-provider {:shell shell :process ::unused :poll-ms 1000
                         :sleep! (or sleep! (fn [_]))}))

(defn- verbs [{:keys [calls]}] (mapv :verb @calls))

(deftest a-worker-is-created-awaited-used-and-deleted
  (let [c    (cluster {:pods ["" "ling-a1-x7 Pending\n" "ling-a1-x7 Running\n"]})
        prov (provider c)
        {:keys [id host]} (:ok (ports/provision! prov spec))]
    (is (= "hive-workers/ling-a1" id))
    (is (= [:create :pods :pods :pods] (verbs c)))
    (testing "the manifest travels on stdin and is the pure one"
      (is (= (json/read-str (json/write-str (job/job-manifest spec)))
             (json/read-str (:in (first @(:calls c)))))))
    (ports/remote-exec! host ["hostname"] {})
    (is (= (k8s/exec-argv {:namespace "hive-workers" :pod "ling-a1-x7" :container "worker" :context "admin@blw"}
                          ["hostname"])
           (:argv (peek @(:calls c)))))
    (is (= (r/ok {:id id :terminated? true}) (ports/terminate! prov id)))
    (is (= (job/delete-argv spec) (:argv (peek @(:calls c)))))
    (testing "a second terminate reaches no cluster"
      (is (= :remote/not-owned (:reason (:ok (ports/terminate! prov id)))))
      (is (= 1 (count (filter #{:delete} (verbs c))))))))

(deftest a-worker-that-never-runs-is-deleted-and-says-why
  (testing "a full quota: the Job controller makes no pod"
    (let [c   (cluster {:pods "" :events "FailedCreate: exceeded quota: workers\n"})
          res (ports/provision! (provider c) (assoc spec :ready-timeout-ms 3000))]
      (is (= :remote/pod-not-ready (:error res)))
      (is (= "FailedCreate: exceeded quota: workers" (:reason res)))
      (is (true? (:terminated? res)))
      (is (= (job/events-argv spec "ling-a1") (:argv (first (filter #(= :events (:verb %)) @(:calls c))))))
      (is (= :delete (peek (verbs c))))))
  (testing "a pod that ended is not waited for"
    (let [c   (cluster {:pods "ling-a1-x7 Failed\n"})
          res (ports/provision! (provider c) spec)]
      (is (= [:remote/pod-ended "Failed"] ((juxt :error :phase) res)))
      (is (= [:create :pods :events :delete] (verbs c)))))
  (testing "an interrupted wait still deletes"
    (let [c (cluster {:pods ""})]
      (is (thrown? InterruptedException
                   (ports/provision! (provider c (fn [_] (throw (InterruptedException.)))) spec)))
      (is (= :delete (peek (verbs c)))))))

(deftest a-refused-create-deletes-nothing
  (let [c   (cluster {:create 1})
        res (ports/provision! (provider c) spec)]
    (is (= :remote/kubectl-failed (:error res)))
    (is (= [:create] (verbs c)) "the name may belong to somebody else's Job")))

(deftest a-failed-delete-can-be-retried
  (let [c    (cluster {:pods "p Running\n" :delete [1 ""]})
        prov (provider c)
        id   (:id (:ok (ports/provision! prov spec)))]
    (is (= :remote/kubectl-failed (:error (ports/terminate! prov id))))
    (is (= {:id id :terminated? true} (:ok (ports/terminate! prov id))))))

(deftest the-limits-are-mandatory
  (doseq [k [:ttl-ms :cpu :memory]]
    (let [c (cluster {})]
      (is (= :remote/invalid-spec (:error (ports/provision! (provider c) (dissoc spec k)))) (str k))
      (is (empty? (verbs c))))))

(deftest mounts-share-one-volume-per-claim
  (let [pod (get-in (job/job-manifest
                     (assoc spec
                            :mounts [{:claim "ws" :mount-path "/w/a" :sub-path "a"}
                                     {:claim "ws" :mount-path "/w/a/.git/hooks" :sub-path "a/.git/hooks" :read-only? true}
                                     {:claim "m2" :mount-path "/m2" :read-only? true}]
                            :scratch [{:mount-path "/tmp" :size "2Gi"} {:mount-path "/build"}]))
                    [:spec :template :spec])]
    (is (= [{:name "claim-0" :persistentVolumeClaim {:claimName "ws"}}
            {:name "claim-1" :persistentVolumeClaim {:claimName "m2"}}
            {:name "scratch-0" :emptyDir {:sizeLimit "2Gi"}}
            {:name "scratch-1" :emptyDir {}}]
           (:volumes pod)))
    (is (= [{:name "claim-0" :mountPath "/w/a" :subPath "a"}
            {:name "claim-0" :mountPath "/w/a/.git/hooks" :subPath "a/.git/hooks" :readOnly true}
            {:name "claim-1" :mountPath "/m2" :readOnly true}
            {:name "scratch-0" :mountPath "/tmp"}
            {:name "scratch-1" :mountPath "/build"}]
           (get-in pod [:containers 0 :volumeMounts])))))

(deftest placement-and-disk-are-said-only-when-asked
  (let [pod-of (fn [s] (get-in (job/job-manifest s) [:spec :template :spec]))
        labels {"app" "runs"}
        pod    (pod-of (assoc spec :nodes ["n1" "n2"] :spread? true :labels labels :disk "10Gi"
                              :requests {:ephemeral-storage "1Gi"}
                              :tolerations [{:key "node-role.kubernetes.io/control-plane" :effect "NoSchedule"}]))]
    (is (= [{:matchExpressions [{:key "kubernetes.io/hostname" :operator "In" :values ["n1" "n2"]}]}]
           (get-in pod [:affinity :nodeAffinity :requiredDuringSchedulingIgnoredDuringExecution :nodeSelectorTerms])))
    (is (= [labels]
           (map #(get-in % [:podAffinityTerm :labelSelector :matchLabels])
                (get-in pod [:affinity :podAntiAffinity :preferredDuringSchedulingIgnoredDuringExecution]))))
    (is (= [{:key "node-role.kubernetes.io/control-plane" :operator "Exists" :effect "NoSchedule"}]
           (:tolerations pod)))
    (is (= {:limits   {:cpu "2" :memory "3Gi" :ephemeral-storage "10Gi"}
            :requests {:cpu "2" :memory "3Gi" :ephemeral-storage "1Gi"}}
           (get-in pod [:containers 0 :resources])))
    (testing "a spec that asks for none of it gets none"
      (is (= [nil nil] ((juxt :affinity :tolerations) (pod-of spec))))
      (is (nil? (:affinity (pod-of (assoc spec :spread? true)))) "nothing to spread by without labels")
      (is (= {:cpu "2" :memory "3Gi"} (get-in (pod-of spec) [:containers 0 :resources :limits]))))))

(deftest the-kind-registers-and-needs-its-ports
  (is (r/ok? (ports/host-provider {:kind :k8s-job :shell ::s :process ::p})))
  (is (= :remote/invalid-config (:error (ports/host-provider {:kind :k8s-job})))))

(def ^:private gen-spec
  (gen/let [ttl  (gen/choose 1000 100000000)
            more (gen/hash-map :requests (gen/elements [{:cpu "100m"} {:memory "1Gi"} {}])
                               :env (gen/map gen/string-alphanumeric gen/string-ascii {:max-elements 3})
                               :labels (gen/map (gen/elements ["app.kubernetes.io/managed-by" "hive/ling"])
                                                gen/string-alphanumeric)
                               :user (gen/choose 1 70000)
                               :priority-class (gen/return "hive-worker")
                               :pull-secrets (gen/vector (gen/return "pull") 0 2))
            ks   (gen/set (gen/elements [:requests :env :labels :user :priority-class :pull-secrets]))]
    (merge spec {:ttl-ms ttl} (select-keys more ks))))

(defspec every-manifest-is-bounded-and-unprivileged 200
  (prop/for-all [s gen-spec]
    (let [{:keys [metadata] js :spec} (job/job-manifest s)
          pod (get-in js [:template :spec])
          c   (first (:containers pod))]
      (and (<= (:ttl-ms s) (* 1000 (:activeDeadlineSeconds js)) (+ 999 (:ttl-ms s)))
           (zero? (:backoffLimit js))
           (pos-int? (:ttlSecondsAfterFinished js))
           (= "Never" (:restartPolicy pod))
           (false? (:automountServiceAccountToken pod))
           (true? (get-in pod [:securityContext :runAsNonRoot]))
           (= ["ALL"] (get-in c [:securityContext :capabilities :drop]))
           (false? (get-in c [:securityContext :allowPrivilegeEscalation]))
           (= {:cpu "2" :memory "3Gi"} (get-in c [:resources :limits]))
           (= "hive-system" (get-in metadata [:labels "app.kubernetes.io/managed-by"]))))))
