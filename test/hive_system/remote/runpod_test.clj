(ns hive-system.remote.runpod-test
  "The RunPod IHostProvider over a stub :http and a manual :schedule. No
   network, no billable resource, no sleeping."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-dsl.result :as r]
            [hive-system.protocols :as proto]
            [hive-system.remote.ports :as ports]
            [hive-system.remote.runpod :as runpod]
            [hive-system.remote.runpod.spec :as spec]))

;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW) <pedrogbranquinho@gmail.com>
;;
;; SPDX-License-Identifier: MIT

(def ^:private gpu-spec {:name "w" :gpu-type "NVIDIA A40" :gpu-count 2 :max-usd-per-hr 1.0 :ttl-ms 3600000})

(def ^:private cpu-spec {:name "c" :cpu {:id "cpu3g"} :memory-gb 14 :disk-gb 20 :max-usd-per-hr 0.2 :ttl-ms 3600000})

(def ^:private gpus [{:id "NVIDIA A40" :price {:secure 0.44 :community 0.35}}])

(def ^:private cpus
  {:cpus [{:id "cpu3c" :vcpu {:min 2 :max 32} :ramGbPerVcpu 2 :maxContainerDiskGbPerVcpu 10 :price {:securePerVcpu 0.03}}
          {:id "cpu3g" :vcpu {:min 2 :max 32} :ramGbPerVcpu 4 :maxContainerDiskGbPerVcpu 10 :price {:securePerVcpu 0.04}}]})

(defn- fake-http
  "Stub v2 API. `pod-bodies` is a seq of GET /pods/:id answers, consumed in order."
  [calls {:keys [created pod-bodies terminate]
          :or   {created {:id "p1" :cost 0.88}
                 pod-bodies [{:id "p1" :ssh {:direct {:host "1.2.3.4" :port 40022 :username "root"}}}]
                 terminate (r/ok {})}}]
  (let [bodies (atom pod-bodies)]
    (fn [{:keys [method path] :as req}]
      (swap! calls conj (select-keys req [:method :path :body]))
      (cond
        (= path "/catalog/gpus")               (r/ok gpus)
        (= path "/catalog/cpus")               (r/ok cpus)
        (and (= :post method) (= path "/pods")) (if (r/err? created) created (r/ok created))
        (str/ends-with? path "/action")        terminate
        :else (let [b (first @bodies)] (when (next @bodies) (swap! bodies rest)) (r/ok b))))))

(defn- manual-schedule
  "A :schedule that records [ms f] and runs nothing; cancel marks it."
  [scheduled]
  (fn [ms f]
    (let [i (count @scheduled)]
      (swap! scheduled conj {:ms ms :f f :cancelled? false})
      (fn [] (swap! scheduled assoc-in [i :cancelled?] true)))))

(defn- shell
  "An IShell whose every command prints STDOUT."
  [stdout]
  (reify proto/IShell
    (shell-exec! [_ _ _] (r/ok {:exit 0 :stdout stdout :stderr "" :duration-ms 1.0}))
    (shell-env [_] {})
    (shell-which [_ p] (r/ok {:path p}))))

(def ^:private process
  (reify proto/IProcess
    (process-spawn! [_ cmd _] (r/ok {:pid 1 :cmd cmd}))
    (process-wait! [_ _ _] (r/ok {:exit-code 0}))
    (process-signal! [_ _ _] (r/ok {:delivered? true}))
    (process-pipe! [_ _ _] (r/ok {}))))

(defn- provider [calls scheduled opts]
  (:ok (ports/host-provider {:kind :runpod :shell (shell "") :process process :poll-ms 10
                             :http (fake-http calls opts) :schedule (manual-schedule scheduled)
                             :now (constantly 0) :sleep! (:sleep! opts (fn [_] nil))})))

(defn- terminations [calls] (filterv #(= {:action "terminate"} (:body %)) @calls))

(defn- created-with [calls] (:body (first (filter #(= [:post "/pods"] ((juxt :method :path) %)) @calls))))

;; -----------------------------------------------------------------------------
;; What to rent
;; -----------------------------------------------------------------------------

(deftest pod-request-always-exposes-ssh
  (is (= {:name "w" :image spec/default-image :cloud "SECURE" :gpu {:id "NVIDIA A40" :count 2}
          :ports ["22/tcp" "8888/http"] :startSsh true :stopAt "1970-01-01T01:01:00Z"}
         (spec/pod-request (assoc gpu-spec :ports ["8888/http" "22/tcp"]) 0))))

(deftest a-cpu-pod-is-as-large-as-it-must-be
  (let [size (fn [s] (let [res (spec/offer (merge cpu-spec s) cpus)]
                       (or (:error res) ((juxt (comp :vcpus :cpu) :usd-per-hr) (:ok res)))))]
    (is (= [4 0.16] (size {})) "memory decides")
    (is (= [2 0.08] (size {:memory-gb 8})))
    (is (= [8 0.32] (size {:disk-gb 41})) "disk decides")
    (is (= [8 0.32] (size {:cpu {:id "cpu3g" :vcpus 5}})) "vCPUs come in powers of two")
    (is (= :remote/too-small (size {:memory-gb 500})))
    (is (= :remote/unpriced (size {:cpu {:id "cpu9"}})))
    (is (= :remote/unpriced (size {:cloud :community})) "RunPod names no such price")
    (is (str/includes? (:message (spec/offer (assoc cpu-spec :cpu {:id "cpu9"}) cpus)) "Known: cpu3c, cpu3g"))))

(deftest a-pod-has-gpus-or-it-has-not
  (let [calls (atom [])
        ask   #(:error (ports/provision! (provider calls (atom []) {}) %))]
    (is (= :remote/invalid-spec
           (ask (assoc gpu-spec :cpu {:id "cpu3g"}))
           (ask (dissoc gpu-spec :gpu-type))
           (ask (assoc cpu-spec :volume-gb 10))
           (ask (dissoc gpu-spec :max-usd-per-hr))
           (ask (dissoc gpu-spec :ttl-ms))))
    (is (empty? @calls) "refused before any request")))

(deftest every-pod-has-a-known-hosts-file-of-its-own
  (let [body {:ssh {:direct {:host "h" :port 7}}}]
    (is (nil? (spec/ssh-target {:ssh {:direct nil}} cpu-spec)))
    (is (= {:host "h" :port 7 :user "hive" :identity-file "/k"
            :options {"StrictHostKeyChecking" "accept-new" "UserKnownHostsFile" "/run/hosts" "IdentitiesOnly" "yes"}}
           (spec/ssh-target body {:user "hive" :identity-file "/k" :known-hosts "/run/hosts"})))))

;; -----------------------------------------------------------------------------
;; Renting
;; -----------------------------------------------------------------------------

(deftest a-cpu-pod-is-rented
  (let [calls (atom [])
        res   (ports/provision! (provider calls (atom []) {:created {:id "p1" :cost 0.16}})
                                (assoc cpu-spec :command ["bash" "-c" "x"]))]
    (is (= {:id "p1" :usd-per-hr 0.16} (dissoc (:ok res) :host)))
    (is (= {:cpu {:id "cpu3g" :vcpuCount 4} :entrypoint ["bash" "-c" "x"] :cmd [] :disk 20}
           (select-keys (created-with calls) [:gpu :cpu :entrypoint :cmd :disk])))))

(deftest catalog-price-over-cap-never-creates
  (let [calls (atom [])
        res   (ports/provision! (provider calls (atom []) {}) (assoc gpu-spec :max-usd-per-hr 0.5))]
    (is (= :remote/over-spend-cap (:error res)))
    (is (= 0.88 (:price-usd-per-hr res)))
    (is (nil? (created-with calls)))))

(deftest unpriced-gpu-never-creates
  (is (= :remote/unpriced (:error (ports/provision! (provider (atom []) (atom []) {}) (assoc gpu-spec :gpu-type "H200"))))))

(deftest happy-path-answers-an-ssh-host-and-arms-the-ttl
  (let [calls (atom []) scheduled (atom [])
        prov  (provider calls scheduled
                        {:pod-bodies [{:id "p1"} {:id "p1" :ssh {:direct {:host "1.2.3.4" :port 40022}}}]})
        res   (ports/provision! prov gpu-spec)]
    (is (= "p1" (:id (:ok res))))
    (is (= {:host "1.2.3.4" :port 40022 :user "root" :options {"StrictHostKeyChecking" "accept-new"}}
           (:target (:host (:ok res)))))
    (is (= [{:ms 3600000 :cancelled? false}] (mapv #(dissoc % :f) @scheduled)))
    (testing "terminate cancels the TTL and calls the API; again is fine"
      (is (r/ok? (ports/terminate! prov "p1")))
      (is (:cancelled? (first @scheduled)))
      (is (r/ok? (ports/terminate! prov "p1")))
      (is (= 2 (count (terminations calls)))))))

;; -----------------------------------------------------------------------------
;; Giving back
;; -----------------------------------------------------------------------------

(deftest ttl-fires-a-terminate
  (let [calls (atom []) scheduled (atom [])]
    (ports/provision! (provider calls scheduled {}) gpu-spec)
    ((:f (first @scheduled)))
    (is (= [{:method :post :path "/pods/p1/action" :body {:action "terminate"}}] (terminations calls)))))

(deftest a-failed-terminate-leaves-the-ttl-armed
  (let [scheduled (atom [])
        prov      (provider (atom []) scheduled {:terminate (r/err :remote/provider-unreachable {})})]
    (ports/provision! prov gpu-spec)
    (is (r/err? (ports/terminate! prov "p1")))
    (is (not (:cancelled? (first @scheduled))))))

(deftest created-pod-over-cap-is-terminated-at-once
  (let [calls (atom []) scheduled (atom [])
        res   (ports/provision! (provider calls scheduled {:created {:id "p1" :cost 5.0}}) gpu-spec)]
    (is (= :remote/over-spend-cap (:error res)))
    (is (true? (:terminated? res)))
    (is (= 1 (count (terminations calls))))
    (is (:cancelled? (first @scheduled)))))

(deftest pod-never-ready-is-terminated
  (let [calls (atom [])
        res   (ports/provision! (provider calls (atom []) {:pod-bodies [{:id "p1"}]})
                                (assoc gpu-spec :ready-timeout-ms 30))]
    (is (= :remote/pod-not-ready (:error res)))
    (is (= 1 (count (terminations calls))))))

(deftest an-interrupted-wait-terminates-the-pod
  (let [calls (atom []) scheduled (atom [])
        prov  (provider calls scheduled {:pod-bodies [{:id "p1"}]
                                         :sleep!     (fn [_] (throw (ex-info "cancelled" {})))})]
    (is (thrown-with-msg? Exception #"cancelled" (ports/provision! prov gpu-spec)))
    (is (= 1 (count (terminations calls))))
    (is (:cancelled? (first @scheduled)))))

(deftest terminate-of-a-gone-pod-is-ok
  (let [prov (provider (atom []) (atom []) {:terminate (r/err :remote/not-found {})})]
    (is (true? (:already-gone? (:ok (ports/terminate! prov "gone")))))))

(deftest with-host-terminates-a-runpod-host
  (let [calls (atom [])]
    (is (= (r/ok :ran) (ports/with-host (provider calls (atom []) {}) gpu-spec (fn [_] (r/ok :ran)))))
    (is (= 1 (count (terminations calls))))))

(deftest live-caller-without-a-key-is-an-err-not-a-request
  (let [ask (fn [cfg] (:error ((runpod/http-caller (assoc cfg :api-key-env "HIVE_SYSTEM_TEST_NO_SUCH_VAR"
                                                          :base-url "http://127.0.0.1:1"))
                               {:method :get :path "/pods"})))]
    (is (= :remote/credentials-missing (ask {}) (ask {:shell (shell "\n") :api-key-cmd ["pass"]})))
    (testing "a command may print it"
      (is (= :remote/provider-unreachable (ask {:shell (shell "key\n") :api-key-cmd ["pass"]}))))))
