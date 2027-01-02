;;;; inspect/pool-test.lisp — the relay pool against a fake relay on 127.0.0.1 (no network).
;;;;
;;;; Publish (fire-and-forget and synchronous, accepted and rejected), subscribe with both
;;;; deliveries (:THREAD, which nobody pumps, and :PUMP), fetch, a relay that drops every
;;;; connection (the pool reconnects and re-subscribes, and a re-sent stored event is not
;;;; delivered twice), a relay that was down at start and comes up later, a standalone relay,
;;;; NOTICEs, and closing everything.  Runs on the main thread, on SBCL and on modus.
;;;;
;;;;   (asdf:load-system "cl-nostr/test") (cl-nostr.pool-test:run)

(defpackage #:cl-nostr.pool-test
  (:use #:cl)
  (:local-nicknames (#:pool #:cl-nostr.pool) (#:r #:cl-nostr.relay) (#:ev #:cl-nostr.event)
                    (#:flt #:cl-nostr.filter) (#:k #:cl-nostr.keys) (#:fr #:cl-nostr.fake-relay)
                    (#:u #:cl-nostr.util))
  (:export #:run))
(in-package #:cl-nostr.pool-test)

(defvar *pass* 0)
(defvar *fail* 0)

(defun check (name got want &key (test #'equal))
  (if (funcall test got want)
      (progn (incf *pass*) (format t "  ok   ~a~%" name))
      (progn (incf *fail*) (format t "  FAIL ~a~%       got  ~s~%       want ~s~%" name got want)))
  (finish-output))

(defun check-true (name got) (check name (and got t) t))

(defun wait-for (pred &key (timeout 10) (pump t))
  "Wait for PRED, pumping (or only sleeping, with :PUMP NIL)."
  (let ((end (+ (get-internal-real-time) (* timeout internal-time-units-per-second))))
    (loop (let ((v (funcall pred))) (when v (return v)))
          (when (> (get-internal-real-time) end) (return nil))
          (if pump (u:wait-step 0.02) (sleep 0.02)))))

;;; What the :THREAD subscription's callbacks see, sent back to the main thread over a channel
;;; (they run on the delivery thread: they hand the event on, as cl-deposits' OWNER-POST does).
(defvar *got* (bobbin:make-channel :capacity (* 1024 1024) :name "pool-test got"))

(defun drain-got (&key (timeout 0))
  "Every message the delivery thread has sent, waiting up to TIMEOUT for the first."
  (let ((out '()))
    (multiple-value-bind (m ok) (bobbin:channel-receive *got* :timeout timeout)
      (when ok (push m out)))
    (loop (multiple-value-bind (m ok) (bobbin:channel-try-receive *got*)
            (unless ok (return)) (push m out)))
    (nreverse out)))

(defun got-until (pred &key (timeout 10))
  "Collect from *GOT* (without pumping) until PRED holds of everything collected."
  (let ((all '()) (end (+ (get-internal-real-time) (* timeout internal-time-units-per-second))))
    (loop (setf all (append all (drain-got :timeout 0.1)))
          (when (or (funcall pred all) (> (get-internal-real-time) end)) (return all)))))

;;; Worker threads: each makes and uses its pool inside WITH-RELAY-OWNER (modus needs it on any
;;; thread but the main one) and reports plain data back on a channel the main thread made.
(defvar *results* (bobbin:make-channel :capacity 65536 :name "pool-test results"))

(defun worker-pool (url out n)
  (handler-case
      (r:with-relay-owner ()
        (let* ((kp (k:generate-keypair))
               (p (pool:make-pool (list url) :timeout 5))
               (heard '()) (oks 0))
          (pool:pool-subscribe p (flt:make-filter :kinds '(1) :authors (list (k:public-hex kp)))
                               :deliver :pump
                               :on-event (lambda (e r) (declare (ignore r)) (push (ev:event-content e) heard)))
          (let* ((connected (r:relay-connected-p (first (pool:pool-relays p))))
                 (e (ev:build-event kp 1 (format nil "w~d" n)))
                 (acks (mapcar #'pool:ack-status (pool:pool-publish-sync p e :timeout 10))))
            (pool:pool-publish p (ev:build-event kp 1 "w-fire")
                               :on-ok (lambda (r a m) (declare (ignore r m)) (when a (incf oks))))
            (wait-for (lambda () (and (member (ev:event-content e) heard :test #'string=) (plusp oks))))
            (let ((fetched (mapcar #'ev:event-content
                                   (pool:fetch-events p (flt:make-filter :ids (list (ev:event-id e))) :timeout 5)))
                  (members (pool::%members p)))
              (pool:close-pool p)
              (bobbin:channel-send out (list :worker n :connected connected
                                             :event (find (ev:event-content e) heard :test #'string=)
                                             :acks acks :on-ok oks :fetched fetched
                                             :closed (mapcar #'r:relay-status members)))))))
    (serious-condition (c) (bobbin:channel-send out (list :worker n :error (princ-to-string c))))))

(defun owner-burst (url out n count)
  "An owner thread publishing COUNT events, each with PUBLISH-SYNC and a fire-and-forget ON-OK,
   while another owner does the same: every OK must come back to the thread whose event it is."
  (handler-case
      (r:with-relay-owner ()
        (let* ((kp (k:generate-keypair))
               (p (pool:make-pool (list url) :timeout 5))
               (mine (make-hash-table :test 'equal))
               (accepted 0) (oks 0) (foreign 0))
          (dotimes (i count)
            (let ((e (ev:build-event kp 1 (format nil "o~d-~d" n i)))
                  (f (ev:build-event kp 1 (format nil "of~d-~d" n i))))
              (setf (gethash (ev:event-id f) mine) t)
              (pool:pool-publish p f :on-ok (lambda (r a m) (declare (ignore r a m))
                                              (if (gethash (ev:event-id f) mine) (incf oks) (incf foreign))))
              (when (eq (pool:ack-status (first (pool:pool-publish-sync p e :timeout 10))) :accepted)
                (incf accepted))))
          (wait-for (lambda () (>= oks count)) :timeout 10)
          (pool:close-pool p)
          (bobbin:channel-send out (list :owner n :accepted accepted :on-ok oks :foreign foreign))))
    (serious-condition (c) (bobbin:channel-send out (list :owner n :error (princ-to-string c))))))

(defun url-of (fake) (format nil "ws://127.0.0.1:~d" (fr::fake-port fake)))

(defun stat (fake key) (getf (fr:fake-relay-stats fake) key))

(defun run ()
  (setf *pass* 0 *fail* 0)
  (format t "~&=== cl-nostr pool vs a fake relay ===~%")
  (let* ((relay1 (fr:start-fake-relay))
         (url1 (url-of relay1))
         (late-port (fr:free-port))
         (url2 (format nil "ws://127.0.0.1:~d" late-port))
         (relay2 nil)
         (kp (k:generate-keypair))
         (me (k:public-hex kp))
         (pumped '())
         (eosed '())
         (p nil))
    (unwind-protect
         (progn
           (format t "~&-- make-pool: one relay up, one down --~%")
           (setf p (let ((pool::*pool-watch-interval* 1) (r:*reconnect-delay* 0.2))
                     (pool:make-pool (list url1 url2) :timeout 5)))
           (check "connected relay" (pool:pool-relay-urls p) (list url1))
           (check "down relay remembered" (pool:pool-unreachable p) (list url2))
           (check "status of the down one" (r:relay-status (second (pool::%members p))) :unreachable)

           (format t "~&-- subscribe: one on its own thread, one pumped --~%")
           (let ((filter (flt:make-filter :kinds '(1) :authors (list me))))
             (pool:pool-subscribe p filter
                                  :on-event (lambda (e relay)
                                              (bobbin:channel-send *got* (list :event (ev:event-id e) (ev:event-content e)
                                                                               (r:relay-url relay))))
                                  :on-eose (lambda (relay) (bobbin:channel-send *got* (list :eose (r:relay-url relay)))))
             (pool:pool-subscribe p filter :deliver :pump
                                  :on-event (lambda (e relay) (push (list (ev:event-content e) (r:relay-url relay)) pumped))
                                  :on-eose (lambda (relay) (push (r:relay-url relay) eosed))))
           (check "thread delivery: EOSE without pumping"
                  (got-until (lambda (all) (find :eose all :key #'first)))
                  (list (list :eose url1)))
           (wait-for (lambda () eosed))
           (check "pump delivery: EOSE" eosed (list url1))

           (format t "~&-- publish --~%")
           (let* ((e1 (ev:build-event kp 1 "hello"))
                  (acks (pool:pool-publish-sync p e1 :timeout 5)))
             (check "publish-sync: accepted, and the down relay named"
                    (mapcar (lambda (a) (list (pool:ack-url a) (pool:ack-status a))) acks)
                    (list (list url1 :accepted) (list url2 :unreachable)))
             (check "thread delivery: the event, nobody pumping"
                    (got-until (lambda (all) (find :event all :key #'first)))
                    (list (list :event (ev:event-id e1) "hello" url1)))
             (wait-for (lambda () pumped))
             (check "pump delivery: the event, with the pool's relay" pumped (list (list "hello" url1)))
             (let ((bad (pool:pool-publish-sync p (ev:build-event kp 1 "reject") :timeout 5)))
               (check "rejected, with the relay's reason"
                      (list (pool:ack-status (first bad)) (pool:ack-message (first bad)))
                      (list :rejected "blocked: test")))
             (let ((heard nil))
               (pool:pool-publish p (ev:build-event kp 1 "fire") :on-ok (lambda (relay acc msg) (declare (ignore msg))
                                                                          (setf heard (list (r:relay-url relay) acc))))
               (check "pool-publish ON-OK, when pumped" (wait-for (lambda () heard)) (list url1 t))
               (setf heard nil)
               (pool:pool-publish p (ev:build-event kp 2 "fire2") :on-ok (lambda (relay acc msg) (declare (ignore msg))
                                                                           (setf heard (list (r:relay-url relay) acc))))
               (check "pool-publish ON-OK, by POOL-PUMP"
                      (loop repeat 500 until heard do (pool:pool-pump p 0.02) finally (return heard))
                      (list url1 t)))
             (check "fetch-events"
                    (mapcar #'ev:event-content
                            (pool:fetch-events p (flt:make-filter :ids (list (ev:event-id e1))) :timeout 5))
                    '("hello"))
             ;; "fire" reached both subscriptions too: let it arrive before starting afresh
             (got-until (lambda (all) (find "fire" all :key #'third :test #'equal)))
             (wait-for (lambda () (find "fire" pumped :key #'first :test #'equal)))
             (drain-got) (setf pumped '())

             (format t "~&-- the relay drops every connection --~%")
             (fr:fake-relay-command relay1 (list :drop))
             (check-true "the pool notices (no pumping)"
                         (wait-for (lambda () (not (r:relay-connected-p (first (pool::%members p))))) :pump nil :timeout 5))
             (check-true "and reconnects by itself"
                         (wait-for (lambda () (r:relay-connected-p (first (pool::%members p)))) :pump nil :timeout 10))
             (check-true "and re-subscribes both subscriptions"
                         (wait-for (lambda () (eql (stat relay1 :subs) 2)) :pump nil :timeout 10))
             ;; another client publishes; the re-sent REQ also re-sent "hello", which must not repeat
             (let ((other (r:connect-relay url1)))
               (unwind-protect
                    (let ((ok nil))
                      (r:publish other (ev:build-event kp 1 "after") :on-ok (lambda (a m) (declare (ignore m)) (setf ok (list a))))
                      (check "standalone relay: publish, OK when pumped" (wait-for (lambda () ok)) (list t)))
                 (r:close-relay other)))
             (let ((all (got-until (lambda (all) (find "after" all :key #'third :test #'equal)))))
               (check "thread delivery after the reconnect"
                      (mapcar #'third (remove :event all :key #'first :test-not #'eq)) '("after")))
             (wait-for (lambda () (find "after" pumped :key #'first :test #'equal)))
             (check "pump delivery after the reconnect, no repeat" (mapcar #'first pumped) '("after"))
             (check "publish-sync after the reconnect"
                    (pool:ack-status (first (pool:pool-publish-sync p (ev:build-event kp 1 "again") :timeout 5)))
                    :accepted)
             ;; "again" reaches both subscriptions too: let it arrive before starting afresh
             (got-until (lambda (all) (find "again" all :key #'third :test #'equal)))
             (wait-for (lambda () (find "again" pumped :key #'first :test #'equal)))
             (drain-got) (setf pumped '())

             (format t "~&-- the relay that was down comes up --~%")
             (setf relay2 (fr:start-fake-relay :port late-port))
             (check-true "it joins the pool"
                         (wait-for (lambda () (member url2 (pool:pool-relay-urls p) :test #'string=))
                                   :pump nil :timeout 15))
             (check "no longer unreachable" (pool:pool-unreachable p) '())
             (check-true "and gets both subscriptions"
                         (wait-for (lambda () (eql (stat relay2 :subs) 2)) :pump nil :timeout 10))
             (let ((other (r:connect-relay url2)))
               (unwind-protect (r:publish other (ev:build-event kp 1 "late"))
                 (wait-for (lambda () (eql (stat relay2 :events) 1)) :pump nil :timeout 5)
                 (r:close-relay other)))
             (check "thread delivery from the late relay"
                    (mapcar #'fourth (remove :event (got-until (lambda (all) (find "late" all :key #'third :test #'equal)))
                                             :key #'first :test-not #'eq))
                    (list url2))
             (check "publish-sync reaches both"
                    (mapcar #'pool:ack-status (pool:pool-publish-sync p (ev:build-event kp 1 "both") :timeout 5))
                    '(:accepted :accepted)))

           (format t "~&-- a relay that hangs up again and again --~%")
           (let* ((relay3 (fr:start-fake-relay)) (url3 (url-of relay3))
                  (stable r::*link-stable-secs*) (link nil))
             (flet ((redial ()
                      "Drop the link's relay's connections; seconds until the link is back."
                      (let ((n (svref (r::relay-state link) r::+st-connects+)) (at (get-internal-real-time)))
                        (fr:fake-relay-command relay3 (list :drop))
                        (wait-for (lambda () (> (svref (r::relay-state link) r::+st-connects+) n)) :pump nil :timeout 30)
                        (/ (- (get-internal-real-time) at) internal-time-units-per-second 1.0))))
               (unwind-protect
                    (progn
                      (setf r::*link-stable-secs* 2
                            link (r::%start-link url3 :reconnect t :retry-first 0.05 :retry-max 60
                                                      :lost-first 0.05 :lost-max 0.2))
                      (wait-for (lambda () (r:relay-connected-p link)) :pump nil)
                      (sleep 2.5)
                      (redial)                      ; lost after a stable life: 0.05 seconds
                      (let ((waits (loop repeat 6 collect (redial))))
                        (check-true "is dialed less and less often, one good connection before or not"
                                    (> (car (last waits)) 1.5)))
                      (sleep 2.5)
                      (check-true "and soon again once it has stayed up" (< (redial) 1.5)))
                 (setf r::*link-stable-secs* stable)
                 (when link (r:close-relay link))
                 (fr:stop-fake-relay relay3))))

           (format t "~&-- pool-unsubscribe --~%")
           (let* ((before (loop for i below r::+delivery-slots+
                                count (let ((th (svref r::*delivery-threads* i)))
                                        (and th (sb-thread:thread-alive-p th)))))
                  (subs (pool:pool-subscribe p (flt:make-filter :kinds '(5)))))
             (check "a subscription per relay" (length subs) 2)
             (check-true "both relays hold three subscriptions"
                         (wait-for (lambda () (and (eql (stat relay1 :subs) 3) (eql (stat relay2 :subs) 3)))
                                   :pump nil :timeout 5))
             (pool:pool-unsubscribe p subs)
             (check-true "and two again after POOL-UNSUBSCRIBE"
                         (wait-for (lambda () (and (eql (stat relay1 :subs) 2) (eql (stat relay2 :subs) 2)))
                                   :pump nil :timeout 5))
             (check-true "its delivery thread ended"
                         (wait-for (lambda () (= before (loop for i below r::+delivery-slots+
                                                              count (let ((th (svref r::*delivery-threads* i)))
                                                                      (and th (sb-thread:thread-alive-p th))))))
                                   :pump nil :timeout 5)))

           (format t "~&-- NOTICE, a refused connect --~%")
           (let* ((notes '())
                  (rl (r:connect-relay url1 :on-notice (lambda (m) (push m notes)))))
             (fr:fake-relay-command relay1 (list :notice "hi there"))
             (check "on-notice, when pumped" (wait-for (lambda () notes)) '("hi there"))
             ;; a relay with no keepalive notices a peer that closed at once, not at a ping
             (fr:fake-relay-command relay1 (list :drop))
             (check-true "a dropped standalone relay notices it (no ping, no pumping)"
                         (wait-for (lambda () (eq (r:relay-status rl) :closed)) :pump nil :timeout 3))
             (r:close-relay rl)
             (check "closed" (r:relay-status rl) :closed))
           (check "connect-relay to nothing signals"
                  (handler-case (progn (r:connect-relay (format nil "ws://127.0.0.1:~d" (fr:free-port)) :timeout 5) :connected)
                    (error () :error))
                  :error)

           (format t "~&-- close --~%")
           (let ((members (pool::%members p))
                 (slots (loop for i below r::+delivery-slots+
                              when (and (svref r::*delivery-threads* i)
                                        (sb-thread:thread-alive-p (svref r::*delivery-threads* i)))
                                collect i)))
             (check "one delivery thread" (length slots) 1)
             (pool:close-pool p) (setf p nil)
             (check "every relay closed" (mapcar #'r:relay-status members) '(:closed :closed))
             (check-true "every I/O thread ended"
                         (every (lambda (m) (eql (svref (r::relay-state m) r::+st-done+) 1)) members))
             (check-true "the delivery thread ended"
                         (wait-for (lambda () (notany (lambda (i) (sb-thread:thread-alive-p (svref r::*delivery-threads* i))) slots))
                                   :pump nil :timeout 5))
             (check-true "the relays see no connection left"
                         (wait-for (lambda () (and (eql (stat relay1 :live) 0) (eql (stat relay2 :live) 0)))
                                   :pump nil :timeout 5))
             (check "nothing left open in this thread's hub" (r::hub-open (r::%current-hub)) '()))

           (format t "~&-- a pool made and used on a worker thread --~%")
           (let ((th (sb-thread:make-thread #'worker-pool :name "pool-test worker"
                                                          :arguments (list url1 *results* 0))))
             (multiple-value-bind (m ok) (bobbin:channel-receive *results* :timeout 60)
               (ignore-errors (sb-thread:join-thread th :default nil))
               (check "the worker's pool" (and ok m)
                      (list :worker 0 :connected t :event "w0" :acks '(:accepted)
                            :on-ok 1 :fetched '("w0") :closed '(:closed)))))

           (format t "~&-- two owners pumping at once --~%")
           (let ((ths (loop for i from 1 to 2
                            collect (sb-thread:make-thread #'owner-burst :name "pool-test owner"
                                                                         :arguments (list url1 *results* i 15))))
                 (got '()))
             (loop repeat 2
                   do (multiple-value-bind (m ok) (bobbin:channel-receive *results* :timeout 90)
                        (when ok (push m got))))
             (dolist (th ths) (ignore-errors (sb-thread:join-thread th :default nil)))
             (check "each owner got every one of its own replies, and none of the other's"
                    (sort (copy-list got) #'< :key #'second)
                    (loop for i from 1 to 2 collect (list :owner i :accepted 15 :on-ok 15 :foreign 0)))))
      (when p (ignore-errors (pool:close-pool p)))
      (fr:stop-fake-relay relay1)
      (when relay2 (fr:stop-fake-relay relay2)))
    (check "the fake relays stopped listening"
           (handler-case (progn (seal.websocket:connect url1) :listening) (error () :closed))
           :closed))
  (format t "~%=== ~d passed, ~d failed ===~%" *pass* *fail*)
  ;; An error, not NIL: test-op ignores what PERFORM returns, so a NIL here passed the suite.
  (when (plusp *fail*) (error "cl-nostr pool gate: ~d failures" *fail*))
  t)
