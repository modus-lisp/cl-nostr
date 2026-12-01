;;;; src/cli.lisp — the `cl-nostr' command: a small demo client.
;;;;
;;;; Generates (or restores) a keypair, connects to a few public relays, and streams the
;;;; live global feed of kind-1 notes, verifying each signature as it arrives.
;;;;
;;;; MAIN takes the argument list and RETURNS an exit code; it never quits.  bin/cl-nostr
;;;; quits with what it returns, and the tests call it in the image -- which is also how a
;;;; Lisp machine with no shell runs it: (cl-nostr.cli:main '("--help")).

(defpackage #:cl-nostr.cli
  (:use #:cl)
  (:local-nicknames (#:keys #:cl-nostr.keys) (#:bech32 #:cl-nostr.bech32)
                    (#:event #:cl-nostr.event) (#:filter #:cl-nostr.filter)
                    (#:pool #:cl-nostr.pool))
  (:export #:main #:usage))

(in-package #:cl-nostr.cli)

(defparameter *default-relays* '("wss://relay.damus.io" "wss://nos.lol" "wss://relay.nostr.band"))

(defun usage (stream)
  (format stream "usage: cl-nostr [nsec1...]

Stream the live global feed of kind-1 notes from public relays, verifying each
signature, until interrupted.  With an nsec1 argument, use that identity instead of
generating a fresh one.

options:
  -h, --help        this text

environment:
  CL_NOSTR_RELAYS   comma-separated relay URLs (default: ~{~a~^, ~})
  LISP              the Lisp bin/cl-nostr runs on (default: sbcl)
" *default-relays*))

(defun split-commas (s)
  (loop with start = 0 for pos = (position #\, s :start start)
        collect (string-trim " " (subseq s start (or pos (length s))))
        while pos do (setf start (1+ pos))))

(defun nsec-p (s) (and (>= (length s) 5) (string= "nsec1" s :end2 5)))

(defun main (args)
  (cond ((intersection args '("-h" "--help") :test #'string=)
         (usage *standard-output*) 0)
        ((or (> (length args) 1) (and args (not (nsec-p (first args)))))
         (format *error-output* "cl-nostr: expected at most one nsec1 key, got ~{~s~^ ~}~%~%" args)
         (usage *error-output*) 2)
        (t (stream-feed (first args)) 0)))

(defun stream-feed (nsec)
  (let* ((kp (if nsec (keys:keypair-from-secret (bech32:nsec-decode nsec)) (keys:make-keypair)))
         (env (uiop:getenv "CL_NOSTR_RELAYS"))
         (relays (if (and env (plusp (length env))) (split-commas env) *default-relays*)))
    (format t "~&[cl-nostr] identity~%")
    (format t "  npub: ~a~%" (bech32:npub-encode (keys:public-hex kp)))
    (format t "  nsec: ~a   (keep this secret)~%" (bech32:nsec-encode (keys:secret-hex kp)))
    (format t "~%[cl-nostr] connecting to relays...~%")
    (let ((pool (pool:make-pool relays)))
      (format t "  connected to ~d/~d relays~%~%[cl-nostr] streaming global feed (Ctrl-C to quit)~%~%"
              (length (pool:pool-relays pool)) (length relays))
      (pool:pool-subscribe
       pool (filter:make-filter :kinds '(1) :limit 20)
       :on-event
       (lambda (ev relay)
         (declare (ignore relay))
         (when (event:verify-event ev)
           (let ((c (substitute #\Space #\Newline (event:event-content ev))))
             (format t "~a │ ~a~%" (subseq (event:event-pubkey ev) 0 8) (subseq c 0 (min 100 (length c))))
             (force-output)))))
      ;; park; the subscription's delivery thread prints (the relays' I/O threads read).
      (loop (sleep 60)))))
