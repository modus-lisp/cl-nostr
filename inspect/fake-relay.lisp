;;;; inspect/fake-relay.lisp — a Nostr relay on 127.0.0.1, for tests.  Plain ws://, NIP-01 only.
;;;;
;;;; It runs on ONE thread of its own that owns the listener and every connection (so it runs on
;;;; modus too, where a socket belongs to the thread that drives it), started on a named function
;;;; with two channels: commands in, reports out.  It keeps every event it is sent, answers REQ
;;;; with the stored matches and EOSE, forwards new events to matching live subscriptions, and
;;;; answers each EVENT with OK (false for an event whose content is "reject").  Filters match on
;;;; ids, authors and kinds.  The test can drop every connection (:DROP) to see a client
;;;; reconnect, have it ping every connection (:PING), and ask for counts (:STATS).  Nothing is left listening after :STOP.

(defpackage #:cl-nostr.fake-relay
  (:use #:cl)
  (:export #:start-fake-relay #:stop-fake-relay #:fake-relay-command #:fake-relay-stats
           #:free-port))
(in-package #:cl-nostr.fake-relay)

(defparameter +guid+ "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")

(defun %server-frame (opcode payload)
  "One unmasked (server) frame."
  (let* ((n (length payload))
         (header (cond ((<= n 125) 2) ((<= n 65535) 4) (t 10)))
         (frame (make-array (+ header n) :element-type '(unsigned-byte 8))))
    (setf (aref frame 0) (logior #x80 opcode))
    (cond ((<= n 125) (setf (aref frame 1) n))
          ((<= n 65535) (setf (aref frame 1) 126 (aref frame 2) (ash n -8) (aref frame 3) (logand n 255)))
          (t (setf (aref frame 1) 127)
             (loop for k from 0 below 8 do (setf (aref frame (+ 2 k)) (ldb (byte 8 (* 8 (- 7 k))) n)))))
    (replace frame payload :start1 header)
    frame))

(defun %read-line-crlf (stream)
  (let ((out (make-string-output-stream)))
    (loop for b = (read-byte stream nil nil)
          do (cond ((null b) (return nil))
                   ((= b 10) (return (string-right-trim '(#\Return) (get-output-stream-string out))))
                   (t (write-char (code-char b) out))))))

(defun %handshake (stream)
  "Read the upgrade request and answer 101.  T on success."
  (let ((key nil))
    (loop for line = (%read-line-crlf stream)
          do (cond ((null line) (return-from %handshake nil))
                   ((string= line "") (return))
                   ((let ((c (position #\: line)))
                      (and c (string-equal (subseq line 0 c) "Sec-WebSocket-Key")))
                    (setf key (string-trim " " (subseq line (1+ (position #\: line))))))))
    (unless key (return-from %handshake nil))
    (let* ((accept (seal:base64-encode (natrium:sha1 (seal:utf8-encode (concatenate 'string key +guid+)))))
           (resp (format nil "HTTP/1.1 101 Switching Protocols~c~cUpgrade: websocket~c~cConnection: Upgrade~c~cSec-WebSocket-Accept: ~a~c~c~c~c"
                         #\Return #\Newline #\Return #\Newline #\Return #\Newline accept
                         #\Return #\Newline #\Return #\Newline)))
      (write-sequence (seal:utf8-encode resp) stream)
      (finish-output stream)
      t)))

(defun %matches-p (filter event)
  (flet ((in (key value)
           (let ((want (gethash key filter)))
             (or (null want) (find value want :test #'equal)))))
    (and (in "ids" (gethash "id" event))
         (in "authors" (gethash "pubkey" event))
         (in "kinds" (gethash "kind" event)))))

(defun %relay-main (ctl report port)
  (let ((listener (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp))
        (conns '())                 ; (socket stream . subs) ; subs: alist subid -> filters
        (events '())                ; (parsed . json), newest first
        (accepted 0) (reqs 0) (published 0))
    (setf (sb-bsd-sockets:sockopt-reuse-address listener) t)
    (sb-bsd-sockets:socket-bind listener #(127 0 0 1) (or port 0))
    (sb-bsd-sockets:socket-listen listener 16)
    (bobbin:channel-send report (list :port (nth-value 1 (sb-bsd-sockets:socket-name listener))))
    (labels ((send (c text)
               (handler-case
                   (progn (write-sequence (%server-frame 1 (seal:utf8-encode text)) (second c))
                          (finish-output (second c)) t)
                 (error () (drop c) nil)))
             (drop (c)
               (ignore-errors (close (second c) :abort t))
               (ignore-errors (sb-bsd-sockets:socket-close (first c)))
               (setf conns (remove c conns)))
             (drop-all () (dolist (c conns) (drop c)))
             (frame-out (c subid json) (send c (format nil "[\"EVENT\",~s,~a]" subid json)))
             (on-text (c text)
               (let ((msg (ignore-errors (json-simple:parse text))))
                 (when (and (vectorp msg) (plusp (length msg)))
                   (let ((type (aref msg 0)))
                     (cond
                       ((equal type "EVENT")
                        (let* ((ev (aref msg 1)) (json (json-simple:stringify ev))
                               (id (gethash "id" ev)))
                          (if (equal (gethash "content" ev) "reject")
                              (send c (format nil "[\"OK\",~s,false,\"blocked: test\"]" id))
                              (progn
                                (unless (find id events :key (lambda (e) (gethash "id" (car e))) :test #'equal)
                                  (push (cons ev json) events)
                                  (incf published)
                                  (dolist (other (copy-list conns))
                                    (loop for (subid . filters) in (cddr other)
                                          when (some (lambda (f) (%matches-p f ev)) filters)
                                            do (frame-out other subid json))))
                                (send c (format nil "[\"OK\",~s,true,\"\"]" id))))))
                       ((equal type "REQ")
                        (incf reqs)
                        (let ((subid (aref msg 1))
                              (filters (coerce (subseq msg 2) 'list)))
                          (setf (cddr c) (cons (cons subid filters)
                                               (remove subid (cddr c) :key #'car :test #'equal)))
                          (dolist (e (reverse events))
                            (when (some (lambda (f) (%matches-p f (car e))) filters)
                              (frame-out c subid (cdr e))))
                          (send c (format nil "[\"EOSE\",~s]" subid))))
                       ((equal type "CLOSE")
                        (setf (cddr c) (remove (aref msg 1) (cddr c) :key #'car :test #'equal))))))))
             (service (c)
               "Read every frame C has ready."
               (loop while (and (member c conns) (ignore-errors (listen (second c))))
                     do (multiple-value-bind (fin opcode payload)
                            (handler-case (seal.websocket:read-frame (second c))
                              (error () (drop c) (return)))
                          (declare (ignore fin))
                          (case opcode
                            (1 (on-text c (seal:utf8-decode payload)))
                            (8 (drop c) (return))
                            (9 (handler-case (progn (write-sequence (%server-frame 10 payload) (second c))
                                                    (finish-output (second c)))
                                 (error () (drop c) (return))))))))
             (accept ()
               (when (sb-sys:wait-until-fd-usable (sb-bsd-sockets:socket-file-descriptor listener) :input 0)
                 (let ((s (ignore-errors (sb-bsd-sockets:socket-accept listener))))
                   (when s
                     (let ((stream (sb-bsd-sockets:socket-make-stream
                                    s :input t :output t :element-type '(unsigned-byte 8)
                                      :buffering :full)))
                       (if (ignore-errors (%handshake stream))
                           (progn (incf accepted) (push (list* s stream nil) conns))
                           (progn (ignore-errors (close stream :abort t))
                                  (ignore-errors (sb-bsd-sockets:socket-close s))))))))))
      (unwind-protect
           (loop
             (multiple-value-bind (m ok) (bobbin:channel-receive ctl :timeout 0.002)
               (when ok
                 (case (first m)
                   (:drop (drop-all) (bobbin:channel-send report (list :dropped)))
                   (:ping (dolist (c (copy-list conns))
                            (ignore-errors (write-sequence (%server-frame 9 #()) (second c)) (finish-output (second c))))
                          (bobbin:channel-send report (list :pinged)))
                   (:notice (dolist (c (copy-list conns))
                              (send c (format nil "[\"NOTICE\",~s]" (second m))))
                            (bobbin:channel-send report (list :noticed)))
                   (:stats (bobbin:channel-send
                            report (list :stats :accepted accepted :live (length conns)
                                         :reqs reqs :events published
                                         :subs (reduce #'+ conns :key (lambda (c) (length (cddr c)))))))
                   (:stop (return)))))
             (accept)
             (dolist (c (copy-list conns)) (service c)))
        (drop-all)
        (ignore-errors (sb-bsd-sockets:socket-close listener))
        (ignore-errors (bobbin:channel-send report (list :stopped)))))))

;;; ---- the test's side ------------------------------------------------------

(defstruct fake ctl report port thread)

(defun fake-relay-command (fake command &key (timeout 10))
  "Send COMMAND to FAKE's thread and return its report."
  (bobbin:channel-send (fake-ctl fake) command)
  (values (bobbin:channel-receive (fake-report fake) :timeout timeout)))

(defun fake-relay-stats (fake) (rest (fake-relay-command fake (list :stats))))

(defvar *channels* '() "Spare channel pairs (a modus channel is never reclaimed): reused.")

(defun start-fake-relay (&key port)
  "Start a relay on 127.0.0.1 (PORT, or an ephemeral one).  Returns the FAKE; FAKE-PORT."
  (let* ((pair (or (pop *channels*)
                   (cons (bobbin:make-channel :capacity 65536 :name "fake relay ctl")
                         (bobbin:make-channel :capacity 65536 :name "fake relay report"))))
         (ctl (car pair)) (report (cdr pair)))
    (bobbin:channel-drain ctl) (bobbin:channel-drain report)
    (let ((th (sb-thread:make-thread #'%relay-main :name "fake relay"
                                                   :arguments (list ctl report port))))
      (multiple-value-bind (m ok) (bobbin:channel-receive report :timeout 10)
        (unless (and ok (eq (first m) :port)) (error "fake relay did not start: ~s" m))
        (make-fake :ctl ctl :report report :port (second m) :thread th)))))

(defun stop-fake-relay (fake)
  (fake-relay-command fake (list :stop))
  (ignore-errors (sb-thread:join-thread (fake-thread fake) :default nil))
  (push (cons (fake-ctl fake) (fake-report fake)) *channels*)
  t)

(defun free-port ()
  "A port nothing listens on: bound, read and closed (127.0.0.1)."
  (let ((s (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect
         (progn (sb-bsd-sockets:socket-bind s #(127 0 0 1) 0)
                (nth-value 1 (sb-bsd-sockets:socket-name s)))
      (sb-bsd-sockets:socket-close s))))
