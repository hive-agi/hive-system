(ns hive-system.remote.runpod
  "IHostProvider renting RunPod pods, with GPUs or without, over its REST v2 API,
   answering an ssh IRemoteHost on the pod's direct-TCP ssh port.

   Design (the money is the hard part, so it is enforced here, not by callers):
     - every spec MUST carry :max-usd-per-hr and :ttl-ms; provision! refuses a
       spec without them before any request is made;
     - the catalog price is checked BEFORE create (:remote/over-spend-cap);
       the price the created pod reports is checked AFTER, and a pod over the
       cap is terminated at once;
     - a pod that never exposes ssh within :ready-timeout-ms is terminated, and
       so is one whose wait is interrupted (:sleep! throws to give up);
     - a TTL terminate is scheduled the moment a pod exists, so a caller that
       dies without with-host still stops billing at :ttl-ms. It stays armed
       until a terminate has succeeded;
     - RunPod itself stops the pod a minute after :ttl-ms, for the case that
       this whole process is gone.
   terminate! is idempotent (a 404 is ok).

   What to rent is hive-system.remote.runpod.spec. The HTTP call is data in the
   record (`:http`, a fn of {:method :path :query :body} -> Result<parsed body>)
   and so are the scheduler (`:schedule`, (fn [ms f]) -> cancel fn) and the clock
   (`:now`), so tests never reach the network and never sleep. `http-caller` is
   the live one: java.net.http, the key read per request, never logged or
   returned."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [hive-dsl.result :as r]
            [hive-system.protocols :as proto]
            [hive-system.remote.ports :as ports]
            [hive-system.remote.runpod.spec :as spec]
            [hive-system.remote.ssh :as ssh]
            [malli.core :as m]
            [taoensso.timbre :as log])
  (:import [java.net URI URLEncoder]
           [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
           [java.time Duration]
           [java.util Timer TimerTask]))

;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW) <pedrogbranquinho@gmail.com>
;;
;; SPDX-License-Identifier: MIT

(def default-base-url "https://api.runpod.io/v2")

;; =============================================================================
;; Effects, all through the injected :http, :schedule, :sleep! and :now
;; =============================================================================

(defn- terminate-pod! [http id]
  (let [res (http {:method :post :path (str "/pods/" id "/action") :body {:action "terminate"}})]
    (if (= :remote/not-found (:error res))
      (r/ok {:id id :terminated? true :already-gone? true})
      (r/map-ok res (fn [_] {:id id :terminated? true})))))

(defn- delete-pod!
  "Terminate the pod ID and disarm its TTL. A failed terminate leaves the TTL
   armed, which then tries again."
  [{:keys [http ttls]} id]
  (let [res (terminate-pod! http id)]
    (if (r/ok? res)
      (when-let [cancel (get @ttls id)]
        (swap! ttls dissoc id)
        (cancel))
      (log/error "runpod: a pod could not be terminated; it may bill until its TTL" {:id id :error (:error res)}))
    res))

(defn- arm-ttl! [{:keys [ttls schedule] :as provider} id ttl-ms]
  (swap! ttls assoc id
         (schedule ttl-ms (fn []
                            (log/warn "runpod: TTL reached" {:id id})
                            (delete-pod! provider id)))))

(defn- await-ssh!
  "Result<pod body>, polled until the pod ID exposes ssh or the spec's
   :ready-timeout-ms has passed."
  [{:keys [http poll-ms sleep!]} id spec]
  (loop [waited 0]
    (r/let-ok [body (http {:method :get :path (str "/pods/" id)})]
      (cond
        (spec/ssh-target body spec)                      (r/ok body)
        (>= waited (:ready-timeout-ms spec 600000))      (r/err :remote/pod-not-ready {:id id :waited-ms waited})
        :else (do (sleep! poll-ms) (recur (+ waited poll-ms)))))))

(defn- open!
  "Result<{:id :host :usd-per-hr}> of the pod CREATED for SPEC, once it can be
   reached and costs what it may."
  [{:keys [shell process] :as provider} spec {:keys [id cost]}]
  (r/let-ok [usd-per-hr (spec/within-cap spec (or cost (:usd-per-hr spec)) :created)
             body       (await-ssh! provider id spec)]
    (r/ok {:id         id
           :host       (ssh/ssh-host (spec/ssh-target body spec) shell process)
           :usd-per-hr usd-per-hr})))

(defn- open-or-delete!
  "`open!`, terminating the pod when it answers an err and when it throws."
  [provider spec {:keys [id] :as created}]
  (let [res (try (open! provider spec created)
                 (catch Throwable t
                   (delete-pod! provider id)
                   (throw t)))]
    (if (r/ok? res)
      res
      (assoc res :id id :terminated? (r/ok? (delete-pod! provider id))))))

(defrecord RunPodProvider [http schedule sleep! now shell process ttls poll-ms]
  ports/IHostProvider
  (provision! [this spec]
    (if-not (m/validate spec/RunPodSpec spec)
      (r/err :remote/invalid-spec {:explain (m/explain spec/RunPodSpec spec)
                                   :message "a RunPod spec needs :max-usd-per-hr, :ttl-ms and either :gpu-type or :cpu"})
      (r/let-ok [catalog (http {:method :get :path (spec/catalog-path spec)})
                 offered (spec/offer spec catalog)
                 _       (spec/within-cap offered (:usd-per-hr offered) :catalog)
                 created (http {:method :post :path "/pods" :body (spec/pod-request offered (now))})]
        (arm-ttl! this (:id created) (:ttl-ms spec))
        (open-or-delete! this offered created))))
  (terminate! [this id]
    (delete-pod! this id)))

;; =============================================================================
;; Live collaborators
;; =============================================================================

(defn- query-string [query]
  (when (seq query)
    (str "?" (str/join "&" (for [[k v] query, x (if (sequential? v) v [v])]
                             (str (URLEncoder/encode (str k) "UTF-8") "=" (URLEncoder/encode (str x) "UTF-8")))))))

(defn- first-line
  "The first line ARGV prints, or nil when it fails or prints none."
  [shell argv]
  (let [res (proto/shell-exec! shell argv {:timeout-ms 15000})]
    (when (and (r/ok? res) (zero? (:exit (:ok res))))
      (some-> (:stdout (:ok res)) str/split-lines first str/trim not-empty))))

(defn- api-key
  "Result<key>: the variable :api-key-env names, else what :api-key-cmd prints."
  [{:keys [shell api-key-env api-key-cmd] :or {api-key-env "RUNPOD_API_KEY"}}]
  (if-let [k (or (not-empty (System/getenv api-key-env))
                 (when (and shell (seq api-key-cmd)) (first-line shell api-key-cmd)))]
    (r/ok k)
    (r/err :remote/credentials-missing {:message (str "No RunPod API key: set " api-key-env " or :api-key-cmd")})))

(defn- refusal
  "What the body TEXT of a refused request says, or nil."
  [text]
  (let [body (:ok (r/try-effect* :remote/provider-unparsable (json/read-str text :key-fn keyword)))
        said (when (map? body) (or (:detail body) (:title body)))]
    (when (string? said) (subs said 0 (min 300 (count said))))))

(defn- answer
  "Result<parsed body> of the response with STATUS and TEXT from PATH."
  [path status text]
  (cond
    (<= 200 status 299) (r/try-effect* :remote/provider-unparsable
                          (when-not (str/blank? text) (json/read-str text :key-fn keyword)))
    (= 404 status)      (r/err :remote/not-found {:path path})
    :else               (r/err :remote/provider-refused
                               {:path path :status status
                                :message (str "RunPod answered " status (some->> (refusal text) (str ": ")))})))

(defn http-caller
  "The live :http fn: one authenticated REST call per use. `cfg`:
   :base-url, :api-key-env (default RUNPOD_API_KEY), and for a machine without
   that variable :api-key-cmd, an argv that prints the key, run through :shell."
  [{:keys [base-url] :or {base-url default-base-url} :as cfg}]
  (let [client (-> (HttpClient/newBuilder) (.connectTimeout (Duration/ofSeconds 15)) (.build))]
    (fn [{:keys [method path query body]}]
      (r/let-ok [k (api-key cfg)]
        (let [base    (-> (HttpRequest/newBuilder (URI/create (str base-url path (query-string query))))
                          (.header "Authorization" (str "Bearer " k))
                          (.header "Content-Type" "application/json")
                          (.timeout (Duration/ofSeconds 30)))
              request (case method
                        :get    (.GET base)
                        :post   (.POST base (HttpRequest$BodyPublishers/ofString (json/write-str (or body {}))))
                        :delete (.DELETE base))]
          (r/let-ok [resp (r/try-effect* :remote/provider-unreachable
                            (.send client (.build request) (HttpResponse$BodyHandlers/ofString)))]
            (answer path (.statusCode resp) (.body resp))))))))

(defn timer-schedule
  "A :schedule fn on one daemon Timer: (fn [ms f]) -> cancel fn."
  []
  (let [timer (Timer. "runpod-ttl" true)]
    (fn [ms f]
      (let [task (proxy [TimerTask] [] (run [] (try (f) (catch Throwable t (log/error t "runpod: TTL task threw")))))]
        (.schedule timer task (long ms))
        (fn [] (.cancel task))))))

(defn runpod-provider
  "An IHostProvider renting RunPod pods. `cfg`: :shell and :process (for the
   ssh host), optional :http, :schedule, :sleep!, :now, :poll-ms, plus
   `http-caller`'s keys."
  [{:keys [shell process http schedule sleep! now poll-ms] :as cfg}]
  (->RunPodProvider (or http (http-caller cfg))
                    (or schedule (timer-schedule))
                    (or sleep! #(Thread/sleep (long %)))
                    (or now #(System/currentTimeMillis))
                    shell process (atom {}) (or poll-ms 5000)))

(defmethod ports/host-provider :runpod [{:keys [shell process] :as cfg}]
  (if (and shell process)
    (r/ok (runpod-provider cfg))
    (r/err :remote/invalid-config {:kind :runpod :needs [:shell :process]})))
