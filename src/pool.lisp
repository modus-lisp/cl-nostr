;;;; src/pool.lisp — a pool of relays: the high-level client surface.
;;;;
;;;; Nostr's redundancy model is "publish to many relays, read from many relays."
;;;; A pool fans publish/subscribe out to all its relays and (for fetch-events)
;;;; deduplicates the merged stream by event id, so the same note arriving from
;;;; three relays is delivered once.

(in-package #:cl-nostr.pool)

(defstruct (pool (:constructor %make-pool))
  (relays '() :type list)
  (unreachable '() :type list)   ; urls we were asked for and could not connect
  (subs '() :type list)          ; stored subscription specs, re-sent to a relay on reconnect
  (verify t)                     ; TLS verification, remembered for reconnects
  (watcher nil)                  ; keepalive + reconnect thread
  (retry '() :type list)         ; (url next-time . delay) per unreachable url: when to try it again
  (lock (bt:make-lock "pool")))

(defparameter *pool-watch-interval* 20
  "Seconds between pool sweeps: ping live relays (relays drop idle sockets) and
reconnect + re-subscribe any that have gone away.")

(defun %connect-with-timeout (url verify on-notice timeout)
  "Connect to URL, abandoning the attempt after TIMEOUT seconds (seal.websocket's
handshake is synchronous and otherwise unbounded).  Returns the relay or NIL.
On modus on THIS thread, the relay's owner: seal bounds each read of the
handshake by TIMEOUT there."
  #+(and modus seal-readiness)
  (ignore-errors (r:connect-relay url :verify verify :on-notice on-notice :timeout timeout))
  #-(and modus seal-readiness)
  (let ((box (list nil nil)))           ; (done? . relay)
    (let ((th (bt:make-thread
               (lambda ()
                 (let ((relay (ignore-errors
                               (r:connect-relay url :verify verify :on-notice on-notice))))
                   (setf (second box) relay (first box) t)))
               :name (format nil "cl-nostr connect ~a" url))))
      (loop with waited = 0.0 with step = 0.1
            until (first box) while (< waited timeout)
            do (sleep step) (incf waited step))
      (unless (first box) (ignore-errors (bt:destroy-thread th)))
      (second box))))

(defun make-pool (&optional urls &key (verify t) (timeout 10))
  "Make a pool, connecting (in parallel) to a list of relay URLS up front."
  (let* ((pool (%make-pool :verify verify))
         (urls (remove nil (if (listp urls) urls (list urls))))
         (results (make-array (length urls) :initial-element nil))
         #+(and modus seal-readiness)
         (threads (loop for url in urls for i from 0
                        do (setf (aref results i) (%connect-with-timeout url verify nil timeout))))
         #-(and modus seal-readiness)
         (threads (loop for url in urls for i from 0
                        collect (let ((i i) (url url))
                                  (bt:make-thread
                                   (lambda ()
                                     (setf (aref results i)
                                           (%connect-with-timeout url verify nil timeout)))
                                   :name (format nil "cl-nostr pool ~a" url))))))
    #-(and modus seal-readiness)
    (dolist (th threads) (ignore-errors (bt:join-thread th)))
    #+(and modus seal-readiness) threads
    ;; A relay that would not connect is REMEMBERED, not silently dropped.  "I published
    ;; to three relays" and "three relays were in my config" are different claims, and a
    ;; pool that forgets the difference cannot tell its caller which one it is making.
    (loop for relay across results
          for url in urls
          do (if relay (push relay (pool-relays pool)) (push url (pool-unreachable pool))))
    (%ensure-watcher pool)                 ; keepalive + auto-reconnect from here on
    pool))

(defun add-relay (pool url &key (verify t) on-notice (timeout 10))
  "Connect to URL and add it to the pool.  Returns the relay (or NIL on failure)."
  (let ((relay (%connect-with-timeout url verify on-notice timeout)))
    (bt:with-lock-held ((pool-lock pool))
      (if relay
          (progn (push relay (pool-relays pool))
                 (setf (pool-unreachable pool)
                       (remove url (pool-unreachable pool) :test #'string=)))
          (pushnew url (pool-unreachable pool) :test #'string=)))
    relay))

(defun pool-relay-urls (pool)
  "The URLs of the relays currently connected in POOL."
  (mapcar #'r:relay-url (%relays pool)))

(defun remove-relay (pool relay-or-url)
  "Close and drop a relay (by object or url)."
  (bt:with-lock-held ((pool-lock pool))
    (let ((relay (if (stringp relay-or-url)
                     (find relay-or-url (pool-relays pool) :key #'r:relay-url :test #'string=)
                     relay-or-url)))
      (when relay
        (r:close-relay relay)
        (setf (pool-relays pool) (remove relay (pool-relays pool)))))))

(defun close-pool (pool)
  "Close every relay in the pool and stop its watcher thread.  Stopping the watcher
matters: it loops forever, so a library call that opens a pool per request would leak
one thread per call without this."
  (let ((watcher (bt:with-lock-held ((pool-lock pool))
                   (prog1 (pool-watcher pool) (setf (pool-watcher pool) nil)))))
    #+(and modus seal-readiness)
    (when watcher (setf r:*pump-hooks* (remove watcher r:*pump-hooks*)))
    #-(and modus seal-readiness)
    (when (and watcher (bt:thread-alive-p watcher))
      (ignore-errors (bt:destroy-thread watcher))))
  (bt:with-lock-held ((pool-lock pool))
    (mapc #'r:close-relay (pool-relays pool))
    (setf (pool-relays pool) '()))
  pool)

(defun %relays (pool)
  (bt:with-lock-held ((pool-lock pool)) (copy-list (pool-relays pool))))

;;; ---- keepalive + reconnect -------------------------------------------------
;;; Nothing reconnects a dropped socket for us, and relays close idle ones,
;;; so a long-lived subscription silently dies.  The pool watcher pings live relays
;;; and, for any that have gone away, reconnects and re-sends the stored subscriptions.

(defun %resubscribe (pool relay)
  "Re-send every stored subscription to RELAY (after a reconnect)."
  (dolist (spec (pool-subs pool))
    (ignore-errors
     (r:subscribe relay (getf spec :filters)
                  :on-event (getf spec :dedup) :on-eose (getf spec :on-eose)))))

(defparameter *unreachable-retry-max* 600
  "Longest wait, in seconds, between tries at a relay that has never connected.  The wait starts
at *POOL-WATCH-INTERVAL* and doubles per failure up to this.")

(defun %pool-sweep (pool)
  "One pass: ping connected relays; reconnect + re-subscribe disconnected ones; try again the
relays that never connected at all.  Reconnects happen OUTSIDE the pool lock (the handshake
blocks), swapping the fresh relay into its cons cell in place so publish/subscribe keep seeing a
live list."
  (let ((cells (bt:with-lock-held ((pool-lock pool))
                 (loop for cell on (pool-relays pool) collect cell))))
    (dolist (cell cells)
      (let ((relay (car cell)))
        (if (r:relay-connected-p relay)
            (r:relay-ping relay)                    ; keepalive (marks dead if the send fails)
            (let ((fresh (%connect-with-timeout (r:relay-url relay) (pool-verify pool) nil 10)))
              (when fresh
                (bt:with-lock-held ((pool-lock pool)) (setf (car cell) fresh))
                ;; the dead one still holds its socket (and, on modus, a place in the pump's
                ;; list): release both
                (ignore-errors (r:close-relay relay))
                (%resubscribe pool fresh)))))))
  (%pool-retry-unreachable pool))

(defun %pool-retry-unreachable (pool)
  "Try again each relay MAKE-POOL could not connect, on a doubling schedule.  One that answers
joins the pool with every stored subscription.

A RELAY DOWN AT START USED TO BE DOWN FOR GOOD.  Only relays that had connected once were ever
revisited, so a process that booted while one of its relays answered 502 (which a relay behind a
CDN does, for minutes at a time) listened on the rest for the whole of its life -- and anybody
who published only there, or read only there, was talking to a process that would never hear
them."
  (let ((now (get-internal-real-time))
        (due '()))
    (bt:with-lock-held ((pool-lock pool))
      (dolist (url (pool-unreachable pool))
        (let ((e (assoc url (pool-retry pool) :test #'string=)))
          (unless e
            (setf e (list* url now *pool-watch-interval*))
            (push e (pool-retry pool)))
          (when (>= now (cadr e)) (push url due)))))
    (dolist (url due)
      (let ((fresh (%connect-with-timeout url (pool-verify pool) nil 10)))
        (bt:with-lock-held ((pool-lock pool))
          (if fresh
              (setf (pool-relays pool) (append (pool-relays pool) (list fresh))
                    (pool-unreachable pool) (remove url (pool-unreachable pool) :test #'string=)
                    (pool-retry pool) (remove url (pool-retry pool) :key #'car :test #'string=))
              (let ((e (assoc url (pool-retry pool) :test #'string=)))
                (when e
                  (setf (cadr e) (+ (get-internal-real-time)
                                    (* (cddr e) internal-time-units-per-second))
                        (cddr e) (min *unreachable-retry-max* (* 2 (cddr e))))))))
        (when fresh (%resubscribe pool fresh))))))

(defun %pool-watch-loop (pool)
  (loop (sleep *pool-watch-interval*) (ignore-errors (%pool-sweep pool))))

(defun %ensure-watcher (pool)
  "Start the pool's keepalive/reconnect thread once.  On modus there is no thread:
the sweep runs from PUMP, every *POOL-WATCH-INTERVAL* seconds."
  #+(and modus seal-readiness)
  (bt:with-lock-held ((pool-lock pool))
    (unless (pool-watcher pool)
      (let* ((next (+ (get-internal-real-time)
                      (* *pool-watch-interval* internal-time-units-per-second)))
             (hook (lambda ()
                     (when (>= (get-internal-real-time) next)
                       (setf next (+ (get-internal-real-time)
                                     (* *pool-watch-interval* internal-time-units-per-second)))
                       (ignore-errors (%pool-sweep pool))))))
        (setf (pool-watcher pool) hook)
        (push hook r:*pump-hooks*))))
  #-(and modus seal-readiness)
  (bt:with-lock-held ((pool-lock pool))
    (unless (and (pool-watcher pool) (bt:thread-alive-p (pool-watcher pool)))
      (setf (pool-watcher pool)
            (bt:make-thread (lambda () (%pool-watch-loop pool)) :name "cl-nostr pool watcher")))))

(defun pool-publish (pool event &key on-ok)
  "Publish EVENT to every connected relay and return its id immediately.  ON-OK, if
given, is called as (relay accepted-p message) once per relay reply.

FIRE AND FORGET.  This tells you nothing about whether the event landed: a websocket
whose socket has gone away swallows the frame without signalling, and a process that
exits here exits before any relay has answered.  Use POOL-PUBLISH-SYNC whenever the
answer matters."
  (dolist (relay (%relays pool) (cl-nostr.event:event-id event))
    ;; REBOUND for the closure.  Whether DOLIST makes a fresh binding per iteration is the
    ;; implementation's choice (CLHS DOLIST); modus assigns one binding, and binds it to NIL for
    ;; the result form -- so every ON-OK was told the relay was NIL.
    (let ((relay relay))
      (ignore-errors
       (r:publish relay event
                  :on-ok (when on-ok
                           (lambda (accepted msg) (funcall on-ok relay accepted msg))))))))

;;; ---- publishing you can believe --------------------------------------------
;;; The relay's OK reply is the ONLY evidence that an event was published.  A send
;;; can vanish without a trace: websocket-driver catches its own write errors and
;;; closes the socket, so nothing is signalled to the caller and nothing is queued.
;;; A publisher that does not wait for OK is guessing — and a script that guesses and
;;; then exits has lost the event.  (That is not hypothetical; it is what silently
;;; dropped two site deployments before this function existed.)

(defclass relay-ack ()
  ((url      :initarg :url      :reader ack-url)
   (event-id :initarg :event-id :reader ack-event-id)
   (status   :initarg :status   :initform :no-reply :reader ack-status
             :documentation
             "One of :ACCEPTED (relay said OK true), :REJECTED (OK false — policy,
paid relay, bad signature), :NO-REPLY (sent, never answered in time), :SEND-FAILED
(the socket would not take it), :UNREACHABLE (never connected at all).")
   (message  :initarg :message  :initform nil :reader ack-message
             :documentation "The relay's own words, when it had any."))
  (:documentation "What one relay did with one event.  A partial result is normal:
relays refuse events for their own reasons and that is not the publisher's failure."))

(defun ack-accepted-p (ack) (eq (ack-status ack) :accepted))
(defun ack-replied-p (ack) (member (ack-status ack) '(:accepted :rejected)))

(defmethod print-object ((a relay-ack) stream)
  (print-unreadable-object (a stream :type t)
    (format stream "~a ~a~@[ ~a~]" (ack-url a) (ack-status a) (ack-message a))))

(defun %reconnect-cell (pool cell)
  "Reconnect the relay in CELL (a cons in POOL-RELAYS), swapping the fresh relay into
place so publishers and subscribers keep seeing a live list.  Returns the relay."
  (let ((fresh (%connect-with-timeout (r:relay-url (car cell)) (pool-verify pool) nil 10)))
    (when fresh
      (bt:with-lock-held ((pool-lock pool)) (setf (car cell) fresh))
      (%resubscribe pool fresh))
    (car cell)))

(defun pool-publish-sync (pool event &key (timeout 8) (retry-after 3) (retries 1))
  "Publish EVENT to every relay and WAIT, up to TIMEOUT seconds, for each one's OK.
Returns a list of RELAY-ACK — one per relay in the pool, plus one :UNREACHABLE ack per
url the pool could not connect to — so the caller can see exactly what happened rather
than a boolean.  Any relay that has not answered after RETRY-AFTER seconds is
reconnected if its socket died and sent the event again (RETRIES times); re-sending is
harmless because relays deduplicate by event id.

Returns as soon as every relay has answered, so the common case costs one round trip."
  (let* ((cells (bt:with-lock-held ((pool-lock pool))
                  (loop for cell on (pool-relays pool) collect cell)))
         (id (cl-nostr.event:event-id event))
         (lock (bt:make-lock "publish-sync"))
         (acks (make-hash-table :test 'equal)))
    (dolist (cell cells)
      (let ((url (r:relay-url (car cell))))
        (setf (gethash url acks)
              (make-instance 'relay-ack :url url :event-id id :status :no-reply))))
    (labels ((note (url status &optional message)
               (bt:with-lock-held (lock)
                 (let ((ack (gethash url acks)))
                   (when (and ack (not (ack-replied-p ack)))
                     (setf (slot-value ack 'status) status
                           (slot-value ack 'message) message)))))
             (send (relay)
               (let ((url (r:relay-url relay)))
                 (handler-case
                     (progn (r:publish relay event
                                       :on-ok (lambda (accepted msg)
                                                (note url (if accepted :accepted :rejected) msg)))
                            ;; a retry that gets out clears an earlier send failure
                            (bt:with-lock-held (lock)
                              (let ((ack (gethash url acks)))
                                (when (eq (ack-status ack) :send-failed)
                                  (setf (slot-value ack 'status) :no-reply
                                        (slot-value ack 'message) nil)))))
                   (serious-condition (c) (note url :send-failed (princ-to-string c))))))
             (outstanding ()
               (remove-if (lambda (cell) (ack-replied-p (gethash (r:relay-url (car cell)) acks)))
                          cells)))
      (dolist (cell cells) (send (car cell)))
      (loop with waited = 0.0 with step = 0.1 with attempts = 0
            until (null (outstanding))
            while (< waited timeout)
            do (u:wait-step step) (incf waited step)
               (when (and retry-after (< attempts retries)
                          (>= waited (* (1+ attempts) retry-after)))
                 (incf attempts)
                 (dolist (cell (outstanding))
                   (unless (r:relay-connected-p (car cell)) (%reconnect-cell pool cell))
                   (send (car cell)))))
      (append (loop for cell in cells collect (gethash (r:relay-url (car cell)) acks))
              (loop for url in (pool-unreachable pool)
                    collect (make-instance 'relay-ack :url url :event-id id
                                                      :status :unreachable
                                                      :message "never connected"))))))

(defun acks-accepted (acks)
  "The subset of ACKS whose relay accepted the event."
  (remove-if-not #'ack-accepted-p acks))

(defun pool-subscribe (pool filters &key on-event on-eose)
  "Subscribe across every relay, de-duplicating events by id.  ON-EVENT is called
(event relay) once per distinct event; ON-EOSE (relay) as each relay finishes its
stored set.  Returns the list of per-relay subscriptions."
  (let* ((seen (make-hash-table :test 'equal))
         (seen-lock (bt:make-lock "seen"))
         (dedup (lambda (event relay)
                  (when on-event
                    (let ((id (cl-nostr.event:event-id event)))
                      (when (bt:with-lock-held (seen-lock)
                              (unless (gethash id seen) (setf (gethash id seen) t)))
                        (funcall on-event event relay)))))))
    ;; remember this subscription so the watcher can re-send it after a reconnect
    (bt:with-lock-held ((pool-lock pool))
      (push (list :filters filters :dedup dedup :on-eose on-eose) (pool-subs pool)))
    (%ensure-watcher pool)
    (loop for relay in (%relays pool)
          collect (r:subscribe relay filters :on-event dedup :on-eose on-eose))))

(defun fetch-events (pool filters &key (timeout 5) limit)
  "Collect stored events matching FILTERS from all relays, blocking until every
relay sends EOSE or TIMEOUT seconds pass.  Deduplicated by id, newest first.
LIMIT caps the returned count."
  (let* ((relays (%relays pool))
         (n (length relays))
         (results '())
         (eose 0)
         (lock (bt:make-lock "fetch"))
         (done (bt:make-condition-variable))
         (seen (make-hash-table :test 'equal)))
    (when (zerop n) (return-from fetch-events '()))
    (flet ((collect (event relay)
             (declare (ignore relay))
             (bt:with-lock-held (lock)
               (let ((id (cl-nostr.event:event-id event)))
                 (unless (gethash id seen)
                   (setf (gethash id seen) t)
                   (push event results)))))
           (eosed (relay)
             (declare (ignore relay))
             (bt:with-lock-held (lock)
               (incf eose)
               (when (>= eose n) (bt:condition-notify done)))))
      (let ((subs (loop for relay in relays
                        collect (cons relay (r:subscribe relay filters
                                                         :on-event #'collect
                                                         :on-eose #'eosed)))))
        ;; On modus no reader thread delivers: the events arrive only while the
        ;; relays are PUMPED, so wait by pumping (WAIT-STEP) rather than on the
        ;; condition variable, which nothing would ever signal.
        #+(and modus seal-readiness)
        (let ((end (+ (get-internal-real-time) (round (* timeout internal-time-units-per-second)))))
          (loop until (or (>= eose n) (>= (get-internal-real-time) end))
                do (u:wait-step 0.05)))
        #-(and modus seal-readiness)
        (bt:with-lock-held (lock)
          (loop until (>= eose n)
                do (unless (bt:condition-wait done lock :timeout timeout)
                     (return))))
        (loop for (relay . sub) in subs do (ignore-errors (r:unsubscribe relay sub)))
        (let ((sorted (sort results #'> :key #'cl-nostr.event:event-created-at)))
          (if (and limit (> (length sorted) limit)) (subseq sorted 0 limit) sorted))))))

(defun fetch-one (pool filters &key (timeout 5))
  "Fetch the single newest event matching FILTERS, or NIL."
  (first (fetch-events pool filters :timeout timeout :limit 1)))
