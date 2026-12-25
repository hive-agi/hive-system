(ns hive-system.remote.k8s-job
  "IHostProvider that CREATES a Kubernetes worker pod and answers the
   IRemoteHost of `hive-system.remote.k8s` on it. The sibling provider there
   only attaches to a pod somebody else owns.

   A worker is a Job, not a bare pod, because the cluster must be able to clean
   up after a caller that died:
     - :ttl-ms is mandatory and becomes activeDeadlineSeconds, so the kubelet
       ends the worker whether or not anybody calls terminate!;
     - a finished Job deletes itself and its pod a minute later;
     - backoffLimit 0 and restartPolicy Never: a worker that was killed (out of
       memory, evicted) stays dead, and the caller decides what to do next.

   :cpu and :memory are mandatory limits, and equal to the requests unless
   :requests says otherwise. The pod runs as a non-root user with no added
   capability, no privilege escalation and no service account token.

   Building the manifest is pure (WorkerSpec -> map). kubectl runs through the
   injected IShell and the wait through the injected :sleep!, so tests reach no
   cluster and never sleep."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [hive-dsl.result :as r]
            [hive-system.protocols :as proto]
            [hive-system.remote.k8s :as k8s]
            [hive-system.remote.ports :as ports]
            [malli.core :as m]))

;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW) <pedrogbranquinho@gmail.com>
;;
;; SPDX-License-Identifier: MIT

(def ^:private Text [:string {:min 1}])

(def ^:private AbsPath [:re #"^/.*"])

(def Quantity
  "A Kubernetes resource quantity: 500m, 2, 3Gi."
  [:re #"^[0-9]+(\.[0-9]+)?(m|k|Ki|M|Mi|G|Gi|T|Ti)?$"])

(def JobName
  "A DNS label with room for the suffix the Job controller adds to its pod."
  [:re #"^[a-z0-9]([-a-z0-9]{0,50}[a-z0-9])?$"])

(def Mount
  "One path of a persistent volume claim, read-only when it says so."
  [:map
   [:claim Text]
   [:mount-path AbsPath]
   [:sub-path {:optional true} [:maybe [:re #"^[^/].*"]]]
   [:read-only? {:optional true} :boolean]])

(def Scratch
  "An empty directory on the node that lives as long as the pod."
  [:map
   [:mount-path AbsPath]
   [:size {:optional true} Quantity]])

(def Toleration
  "A node taint the worker accepts: any value of :key with :effect."
  [:map
   [:key Text]
   [:effect [:enum "NoSchedule" "PreferNoSchedule" "NoExecute"]]])

(def WorkerSpec
  "provision! spec: what to run, and the three limits no worker starts without
   (:ttl-ms, :cpu, :memory).

   Where it runs: :nodes names the hosts that may take it, :tolerations the
   taints it accepts, and :spread? prefers a node without another worker of the
   same :labels. :disk limits what it writes to the node; a namespace whose
   quota counts ephemeral storage refuses a worker without it."
  [:map
   [:namespace Text]
   [:name JobName]
   [:image Text]
   [:ttl-ms [:int {:min 1000}]]
   [:cpu Quantity]
   [:memory Quantity]
   [:requests {:optional true} [:map-of [:enum :cpu :memory :ephemeral-storage] Quantity]]
   [:command {:optional true} [:vector {:min 1} :string]]
   [:env {:optional true} [:map-of :string :string]]
   [:workdir {:optional true} AbsPath]
   [:mounts {:optional true} [:sequential Mount]]
   [:scratch {:optional true} [:sequential Scratch]]
   [:labels {:optional true} [:map-of :string :string]]
   [:node-selector {:optional true} [:map-of :string :string]]
   [:nodes {:optional true} [:sequential Text]]
   [:tolerations {:optional true} [:sequential Toleration]]
   [:spread? {:optional true} :boolean]
   [:disk {:optional true} Quantity]
   [:priority-class {:optional true} Text]
   [:pull-secrets {:optional true} [:sequential Text]]
   [:user {:optional true} [:int {:min 1}]]
   [:group {:optional true} [:int {:min 1}]]
   [:ready-timeout-ms {:optional true} [:int {:min 1}]]
   [:context {:optional true} [:maybe Text]]
   [:kubeconfig {:optional true} [:maybe Text]]])

;; =============================================================================
;; Pure: spec -> manifest, kubectl output -> pod state
;; =============================================================================

(def ^:private idle-command
  "Keeps the pod up for exec. The shell stays in front so a TERM ends it at once."
  ["sh" "-c" "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"])

(def ^:private finished-ttl-s 60)

(defn- volume-parts
  "{:volumes :volumeMounts} for the spec's claims and scratch directories. A
   claim mounted at several paths is one volume."
  [{:keys [mounts scratch]}]
  (let [claims  (vec (distinct (map :claim mounts)))
        volume  (zipmap claims (map #(str "claim-" %) (range)))
        scratch (map-indexed (fn [i s] (assoc s :id (str "scratch-" i))) scratch)]
    {:volumes
     (into (mapv (fn [c] {:name (volume c) :persistentVolumeClaim {:claimName c}}) claims)
           (map (fn [{:keys [id size]}] {:name id :emptyDir (if size {:sizeLimit size} {})}))
           scratch)
     :volumeMounts
     (into (mapv (fn [{:keys [claim mount-path sub-path read-only?]}]
                   (cond-> {:name (volume claim) :mountPath mount-path}
                     sub-path   (assoc :subPath sub-path)
                     read-only? (assoc :readOnly true)))
                 mounts)
           (map (fn [{:keys [id mount-path]}] {:name id :mountPath mount-path}))
           scratch)}))

(defn- container
  [{:keys [image command env workdir cpu memory disk requests]} volume-mounts]
  (cond-> {:name            "worker"
           :image           image
           :command         (or command idle-command)
           :resources       {:limits   (cond-> {:cpu cpu :memory memory}
                                         disk (assoc :ephemeral-storage disk))
                             :requests (merge {:cpu cpu :memory memory} requests)}
           :securityContext {:allowPrivilegeEscalation false
                             :capabilities             {:drop ["ALL"]}}
           :volumeMounts    volume-mounts}
    (seq env) (assoc :env (mapv (fn [[k v]] {:name k :value v}) (sort-by key env)))
    workdir   (assoc :workingDir workdir)))

(def ^:private hostname-label "kubernetes.io/hostname")

(defn- affinity
  "The pod's affinity for the spec's :nodes (required) and :spread? (preferred),
   or nil when it names neither."
  [{:keys [nodes spread? labels]}]
  (not-empty
   (cond-> {}
     (seq nodes)
     (assoc :nodeAffinity
            {:requiredDuringSchedulingIgnoredDuringExecution
             {:nodeSelectorTerms
              [{:matchExpressions [{:key hostname-label :operator "In" :values (vec nodes)}]}]}})

     (and spread? (seq labels))
     (assoc :podAntiAffinity
            {:preferredDuringSchedulingIgnoredDuringExecution
             [{:weight 100
               :podAffinityTerm {:topologyKey   hostname-label
                                 :labelSelector {:matchLabels labels}}}]}))))

(defn- pod-spec
  [{:keys [node-selector tolerations priority-class pull-secrets user group] :as spec}]
  (let [{:keys [volumes volumeMounts]} (volume-parts spec)
        affinity                       (affinity spec)]
    (cond-> {:restartPolicy                 "Never"
             :automountServiceAccountToken  false
             :enableServiceLinks            false
             ;; the pause container then reaps what a killed command leaves
             :shareProcessNamespace         true
             :terminationGracePeriodSeconds 5
             :securityContext               (cond-> {:runAsNonRoot   true
                                                     :seccompProfile {:type "RuntimeDefault"}}
                                              user  (assoc :runAsUser user)
                                              group (assoc :runAsGroup group))
             :containers                    [(container spec volumeMounts)]
             :volumes                       volumes}
      (seq node-selector) (assoc :nodeSelector node-selector)
      affinity            (assoc :affinity affinity)
      (seq tolerations)   (assoc :tolerations (mapv #(assoc % :operator "Exists") tolerations))
      priority-class      (assoc :priorityClassName priority-class)
      (seq pull-secrets)  (assoc :imagePullSecrets (mapv (fn [n] {:name n}) pull-secrets)))))

(defn job-manifest
  "The Job that runs one worker for `spec`. Pure."
  [{:keys [namespace name ttl-ms labels] :as spec}]
  (let [labels (merge labels {"app.kubernetes.io/managed-by" "hive-system"})]
    {:apiVersion "batch/v1"
     :kind       "Job"
     :metadata   {:name name :namespace namespace :labels labels}
     :spec       {:backoffLimit            0
                  :activeDeadlineSeconds   (quot (+ ttl-ms 999) 1000)
                  :ttlSecondsAfterFinished finished-ttl-s
                  :template                {:metadata {:labels labels}
                                            :spec     (pod-spec spec)}}}))

(m/=> job-manifest [:=> [:cat WorkerSpec] :map])

(defn create-argv
  "argv creating the manifest given on stdin. `create`, never `apply`: a name
   already taken is an error, not somebody else's Job changed."
  [spec]
  (into (k8s/kubectl spec) ["create" "-f" "-" "-o" "name"]))

(defn delete-argv
  "argv deleting the spec's Job and, through it, the pod."
  [spec]
  (into (k8s/kubectl spec) ["delete" "job" (:name spec) "--ignore-not-found" "--wait=false"]))

(defn events-argv
  "argv listing the events of the object `object-name`, oldest first."
  [spec object-name]
  (into (k8s/kubectl spec)
        ["get" "events" "--field-selector" (str "involvedObject.name=" object-name)
         "--sort-by" ".lastTimestamp"
         "-o" "jsonpath={range .items[*]}{.reason}: {.message}{\"\\n\"}{end}"]))

(defn- pod-of-job
  "{:pod :phase} from `k8s/running-pod-argv` output, or nil before the Job
   controller has made the pod."
  [stdout]
  (let [[pod phase] (str/split (str/trim (or stdout "")) #"\s+")]
    (when-not (str/blank? pod) {:pod pod :phase phase})))

;; =============================================================================
;; Effects, through the injected shell and sleep!
;; =============================================================================

(def ^:private default-ready-timeout-ms 120000)

(defn- kubectl!
  "Result<stdout> of one kubectl call; a non-zero exit is an err."
  [shell argv in]
  (r/let-ok [{:keys [exit stdout stderr]}
             (proto/shell-exec! shell argv (cond-> {:timeout-ms 30000} in (assoc :in in)))]
    (if (zero? exit)
      (r/ok stdout)
      (r/err :remote/kubectl-failed {:exit exit :stderr stderr}))))

(defn- await-running!
  "Result<pod name>, polled every `poll-ms` for the spec's :ready-timeout-ms."
  [{:keys [shell sleep! poll-ms]} spec]
  (let [argv  (k8s/running-pod-argv spec (str "job-name=" (:name spec)))
        limit (or (:ready-timeout-ms spec) default-ready-timeout-ms)]
    (loop [waited 0]
      (r/let-ok [out (kubectl! shell argv nil)]
        (let [{:keys [pod phase]} (pod-of-job out)]
          (cond
            (= "Running" phase)               (r/ok pod)
            (#{"Failed" "Succeeded"} phase)   (r/err :remote/pod-ended {:pod pod :phase phase})
            (>= waited limit)                 (r/err :remote/pod-not-ready
                                                     {:pod pod :phase phase :waited-ms waited})
            :else (do (sleep! poll-ms) (recur (+ waited poll-ms)))))))))

(defn- why
  "The last event of the pod, or of the Job when no pod was made (a full quota
   shows up there). nil when kubectl cannot say."
  [shell spec pod]
  (let [res (kubectl! shell (events-argv spec (or pod (:name spec))) nil)]
    (when (r/ok? res)
      (last (remove str/blank? (str/split-lines (or (:ok res) "")))))))

(defn- delete-job!
  "Delete the Job `id` stands for and forget it. A failed delete keeps the id,
   so terminate! can be called again; the deadline ends the worker regardless."
  [{:keys [shell owned]} id spec]
  (r/let-ok [_ (kubectl! shell (delete-argv spec) nil)]
    (swap! owned dissoc id)
    (r/ok {:id id :terminated? true})))

(defn- await-or-delete!
  "`await-running!`, deleting the Job when the pod does not come up and when the
   wait itself is interrupted."
  [provider id spec]
  (let [ready (try (await-running! provider spec)
                   (catch Throwable t
                     (delete-job! provider id spec)
                     (throw t)))]
    (if (r/ok? ready)
      ready
      (let [reason (why (:shell provider) spec (:pod ready))]
        (assoc ready
               :id id
               :reason reason
               :terminated? (r/ok? (delete-job! provider id spec)))))))

(defrecord K8sJobProvider [shell process sleep! poll-ms owned]
  ports/IHostProvider
  (provision! [this spec]
    (if-not (m/validate WorkerSpec spec)
      (r/err :remote/invalid-spec {:explain (m/explain WorkerSpec spec)
                                   :message "a worker spec needs :ttl-ms, :cpu and :memory"})
      (r/let-ok [_ (kubectl! shell (create-argv spec) (json/write-str (job-manifest spec)))]
        (let [id (str (:namespace spec) "/" (:name spec))]
          (swap! owned assoc id spec)
          (r/let-ok [pod (await-or-delete! this id spec)]
            (r/ok {:id   id
                   :host (k8s/k8s-host (into {:pod pod :container "worker"}
                                             (filter (comp some? val))
                                             (select-keys spec [:namespace :context :kubeconfig]))
                                       shell process)}))))))
  (terminate! [this id]
    (if-let [spec (get @owned id)]
      (delete-job! this id spec)
      (r/ok {:id id :terminated? false :reason :remote/not-owned}))))

(defn k8s-job-provider
  "An IHostProvider creating worker pods. `cfg`: :shell (IShell) and :process
   (IProcess), optional :sleep! (fn [ms]) and :poll-ms."
  [{:keys [shell process sleep! poll-ms]}]
  (->K8sJobProvider shell process (or sleep! #(Thread/sleep (long %))) (or poll-ms 1000) (atom {})))

(defmethod ports/host-provider :k8s-job [{:keys [shell process] :as cfg}]
  (if (and shell process)
    (r/ok (k8s-job-provider cfg))
    (r/err :remote/invalid-config {:kind :k8s-job :needs [:shell :process]})))
