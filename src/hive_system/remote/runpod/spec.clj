(ns hive-system.remote.runpod.spec
  "What to rent from RunPod, as data. Pure: a spec and the catalog go in, a price
   and the v2 request body come out.

   A pod has GPUs or it has not. One without is asked for by :cpu, and RunPod
   derives its memory and its largest disk from the number of vCPUs, so `offer`
   takes the smallest number that has room for :memory-gb and :disk-gb."
  (:require [clojure.string :as str]
            [hive-dsl.result :as r]
            [malli.core :as m])
  (:import [java.time Instant]
           [java.time.temporal ChronoUnit]))

;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW) <pedrogbranquinho@gmail.com>
;;
;; SPDX-License-Identifier: MIT

(def default-image "runpod/pytorch:1.0.2-cu1281-torch280-ubuntu2404")

(def ^:private Text [:string {:min 1}])

(def ^:private Count [:int {:min 1}])

(def RunPodSpec
  "What to rent, and the two limits no pod is rented without.

   :command replaces the entrypoint of the image. :user is who ssh logs in as,
   root unless RunPod or the spec says otherwise. :known-hosts is a file for the
   host key of this pod alone: every pod has a new key, and RunPod gives the
   address of an old pod to a new one."
  [:and
   [:map
    [:name Text]
    [:max-usd-per-hr [:and number? [:> 0]]]
    [:ttl-ms Count]
    [:gpu-type {:optional true} Text]
    [:gpu-count {:optional true} Count]
    [:cpu {:optional true} [:map
                            [:id Text]
                            [:vcpus {:optional true} [:int {:min 2}]]]]
    [:memory-gb {:optional true} Count]
    [:image {:optional true} Text]
    [:command {:optional true} [:vector {:min 1} :string]]
    [:cloud {:optional true} [:enum :secure :community]]
    [:data-centers {:optional true} [:vector :string]]
    [:disk-gb {:optional true} Count]
    [:volume-gb {:optional true} Count]
    [:volume-path {:optional true} :string]
    [:ports {:optional true} [:vector :string]]
    [:env {:optional true} [:map-of :string :string]]
    [:min-cuda {:optional true} :string]
    [:user {:optional true} [:maybe Text]]
    [:identity-file {:optional true} [:maybe Text]]
    [:known-hosts {:optional true} [:maybe Text]]
    [:ready-timeout-ms {:optional true} Count]]
   [:fn {:error/message "a pod has either :gpu-type or :cpu"}
    (fn [{:keys [gpu-type cpu]}] (not= (some? gpu-type) (some? cpu)))]
   [:fn {:error/message "a pod without GPUs has no volume"}
    (fn [{:keys [cpu volume-gb]}] (not (and cpu volume-gb)))]])

;; -----------------------------------------------------------------------------
;; Price
;; -----------------------------------------------------------------------------

(defn catalog-path
  "Where the catalog has the row of SPEC."
  [spec]
  (if (:cpu spec) "/catalog/cpus" "/catalog/gpus"))

(defn- rows [body k] (if (sequential? body) body (get body k)))

(defn- gpu-offer [{:keys [gpu-type gpu-count cloud] :as spec} body]
  (let [row   (first (filter #(= gpu-type (:id %)) (rows body :gpus)))
        price (get-in row [:price (or cloud :secure)])]
    (if price
      (r/ok (assoc spec :usd-per-hr (* price (or gpu-count 1))))
      (r/err :remote/unpriced {:message (str "the catalog has no price for " gpu-type)}))))

(defn- fits?
  "Is a pod of VCPUS on the flavor ROW large enough for SPEC?"
  [{:keys [cpu memory-gb disk-gb]} {:keys [ramGbPerVcpu maxContainerDiskGbPerVcpu]} vcpus]
  (and (<= (:vcpus cpu 2) vcpus)
       (<= (or memory-gb 0) (* vcpus (or ramGbPerVcpu 0)))
       (or (nil? maxContainerDiskGbPerVcpu)
           (<= (or disk-gb 0) (* vcpus maxContainerDiskGbPerVcpu)))))

(defn- sizes
  "The numbers of vCPUs the flavor ROW is rented with: powers of two."
  [{{lo :min hi :max} :vcpu}]
  (->> (iterate #(* 2 %) 2)
       (drop-while #(< % (or lo 2)))
       (take-while #(<= % (or hi 0)))))

(defn- cpu-offer [{:keys [cpu cloud] :as spec} body]
  (let [all   (rows body :cpus)
        row   (first (filter #(= (:id cpu) (:id %)) all))
        price (when (= :secure (or cloud :secure)) (get-in row [:price :securePerVcpu]))
        vcpus (first (filter #(fits? spec row %) (sizes row)))]
    (cond
      (nil? price) (r/err :remote/unpriced {:message (str "the catalog has no price for " (:id cpu) ". Known: "
                                                          (str/join ", " (sort (keep :id all))))})
      (nil? vcpus) (r/err :remote/too-small {:message (str "no size of " (:id cpu) " is large enough")})
      :else        (r/ok (-> spec
                             (assoc-in [:cpu :vcpus] vcpus)
                             (assoc :usd-per-hr (* vcpus price)))))))

(defn offer
  "Result<SPEC with its :usd-per-hr and, without GPUs, the vCPUs it gets>, from
   the catalog BODY."
  [spec body]
  (if (:cpu spec) (cpu-offer spec body) (gpu-offer spec body)))

(m/=> offer [:=> [:cat RunPodSpec [:maybe [:or :map [:sequential :map]]]]
             [:or [:map [:ok [:map [:usd-per-hr number?]]]] [:map [:error :keyword]]]])

(defn within-cap
  "Result<USD-PER-HR> when it is known and not above the cap of SPEC."
  [spec usd-per-hr stage]
  (let [cap (:max-usd-per-hr spec)]
    (cond
      (nil? usd-per-hr)  (r/err :remote/unpriced {:stage stage})
      (> usd-per-hr cap) (r/err :remote/over-spend-cap
                                {:price-usd-per-hr usd-per-hr :max-usd-per-hr cap :stage stage
                                 :message (str "the pod costs " usd-per-hr " USD per hour, the limit is " cap)})
      :else              (r/ok usd-per-hr))))

;; -----------------------------------------------------------------------------
;; Request and answer
;; -----------------------------------------------------------------------------

(def ^:private stop-grace-ms
  "How long after the TTL RunPod itself stops the pod. By then the caller has
   deleted it, unless the caller died."
  60000)

(defn stop-at
  "When RunPod itself stops a pod of SPEC made at NOW-MS, as it wants to read it."
  [{:keys [ttl-ms]} now-ms]
  (str (.truncatedTo (Instant/ofEpochMilli (+ now-ms ttl-ms stop-grace-ms)) ChronoUnit/SECONDS)))

(m/=> stop-at [:=> [:cat RunPodSpec :int] :string])

(defn- hardware [{:keys [gpu-type gpu-count min-cuda cpu]}]
  (if cpu
    {:cpu {:id (:id cpu) :vcpuCount (:vcpus cpu 2)}}
    {:gpu (cond-> {:id gpu-type :count (or gpu-count 1)}
            min-cuda (assoc :minCudaVersion min-cuda))}))

(defn pod-request
  "The v2 create body for SPEC made at NOW-MS. Ssh (22/tcp) is always exposed,
   and the account's public keys are in the pod."
  [{:keys [name image command cloud data-centers disk-gb volume-gb volume-path ports env] :as spec} now-ms]
  (cond-> (merge {:name     name
                  :image    (or image default-image)
                  :cloud    (str/upper-case (clojure.core/name (or cloud :secure)))
                  :ports    (vec (distinct (into ["22/tcp"] ports)))
                  :startSsh true
                  :stopAt   (stop-at spec now-ms)}
                 (hardware spec))
    command            (assoc :entrypoint command :cmd [])
    (seq data-centers) (assoc :dataCenterIds data-centers)
    disk-gb            (assoc :disk disk-gb)
    volume-gb          (assoc :mounts {:persistent {:size volume-gb :path (or volume-path "/workspace")}})
    (seq env)          (assoc :env env)))

(m/=> pod-request [:=> [:cat RunPodSpec :int] :map])

(defn ssh-target
  "The HostTarget for the direct ssh of the pod BODY, or nil while it has none."
  [body {:keys [user identity-file known-hosts]}]
  (let [{:keys [host port username]} (get-in body [:ssh :direct])]
    (when (and host port)
      (cond-> {:host host :port (long port) :user (or user username "root")
               :options (cond-> {"StrictHostKeyChecking" "accept-new"}
                          known-hosts   (assoc "UserKnownHostsFile" known-hosts)
                          ;; or the server counts every key of the agent first
                          identity-file (assoc "IdentitiesOnly" "yes"))}
        identity-file (assoc :identity-file identity-file)))))
