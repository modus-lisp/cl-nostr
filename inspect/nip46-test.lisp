;;;; inspect/nip46-test.lisp -- NIP-46 remote signing between a bunker and a client, no relay: the
;;;; events go from one to the other by hand.  The bunker URI both ways; connect with a wrong
;;;; secret, the right one, and the spent one; every method, approved and refused; a stranger;
;;;; forged and misaddressed requests.
;;;;
;;;;   (asdf:load-system "cl-nostr/test") (cl-nostr.nip46-test:run)

(defpackage #:cl-nostr.nip46-test
  (:use #:cl)
  (:local-nicknames (#:n #:cl-nostr.nip46) (#:ev #:cl-nostr.event) (#:k #:cl-nostr.keys)
                    (#:nip44 #:cl-nostr.nip44) (#:u #:cl-nostr.util))
  (:export #:run))
(in-package #:cl-nostr.nip46-test)

(defvar *pass* 0)
(defvar *fail* 0)

(defun check (name got want &key (test #'equal))
  (if (funcall test got want)
      (progn (incf *pass*) (format t "  ok   ~a~%" name))
      (progn (incf *fail*) (format t "  FAIL ~a~%       got  ~s~%       want ~s~%" name got want)))
  (finish-output))

(defun check-true (name got) (check name (and got t) t))

(defun ask (signer client-kp method params &key (approve t))
  "CLIENT-KP's request through SIGNER, approved or not where asked: (list RESULT ERROR) as the
client reads the response, and the action the signer took."
  (multiple-value-bind (req id) (n:client-request client-kp (n:signer-pubkey signer) method params)
    (let* ((r (n:signer-open signer (ev:event->json req)))
           (action (and r (n:request-action signer r)))
           (resp (and r (n:signer-handle signer (ev:event->json req) (constantly approve)))))
      (if resp
          (multiple-value-bind (result error rid) (n:client-read client-kp (ev:event->json resp))
            (list :action action :result result :error error :id-matches (equal rid id)
                  :p (ev:p-tags resp) :valid (ev:valid-event-p resp)))
          (list :action action :none t)))))

(defun run ()
  (setf *pass* 0 *fail* 0)
  (format t "~&-- NIP-46: a bunker and a client --~%")
  (let* ((user (k:generate-keypair)) (app (k:generate-keypair)) (stranger (k:generate-keypair))
         (third (k:generate-keypair))
         (s (n:make-signer user :relays '("wss://relay.example/a b"))))
    (n:signer-new-secret s)
    (let ((uri (n:bunker-uri s)))
      (multiple-value-bind (pk relays secret) (n:parse-bunker-uri uri)
        (check "the bunker URI names the signer" pk (k:public-hex user))
        (check "and its relay, escaped and back" relays '("wss://relay.example/a b"))
        (check "and the secret" secret (n:signer-secret s))))
    (let ((r (ask s app "ping" '())))
      (check "before connect: refused" (getf r :action) :refuse)
      (check "  the error says so" (search "unauthorized" (or (getf r :error) "")) 0))
    (let ((r (ask s app "connect" (list (n:signer-pubkey s) "not-the-secret"))))
      (check "connect, wrong secret: refused" (getf r :error) "invalid secret"))
    (let ((r (ask s app "connect" (list (n:signer-pubkey s) (n:signer-secret s)) :approve nil)))
      (check "connect, right secret: asked" (getf r :action) :ask)
      (check "  the user says no: rejected" (getf r :error) "rejected by the user")
      (check "  the secret is not spent" (and (n:signer-secret s) t) t))
    (let* ((secret (n:signer-secret s))
           (r (ask s app "connect" (list (n:signer-pubkey s) secret))))
      (check "connect, approved: ack" (getf r :result) "ack")
      (check "  the response is to the app" (getf r :p) (list (k:public-hex app)))
      (check "  signed, and its id the request's" (list (getf r :valid) (getf r :id-matches)) '(t t))
      (check "  the secret is spent" (n:signer-secret s) nil)
      (check "  the spent secret lets no one else in"
             (getf (ask s stranger "connect" (list (n:signer-pubkey s) secret)) :action) :refuse))
    (check "ping: pong, without asking" (subseq (ask s app "ping" '()) 0 4) '(:action :answer :result "pong"))
    (check "get_public_key" (getf (ask s app "get_public_key" '()) :result) (k:public-hex user))
    (let* ((unsigned "{\"kind\":1,\"content\":\"hello from the Palm\",\"tags\":[[\"t\",\"palm\"]],\"created_at\":1765500000}")
           (r (ask s app "sign_event" (list unsigned)))
           (e (ev:json->event (getf r :result))))
      (check "sign_event: asked" (getf r :action) :ask)
      (check "  the result verifies" (ev:valid-event-p e) t)
      (check "  signed by the user" (ev:event-pubkey e) (k:public-hex user))
      (check "  as asked" (list (ev:event-kind e) (ev:event-content e) (ev:event-tags e) (ev:event-created-at e))
             '(1 "hello from the Palm" (("t" "palm")) 1765500000)))
    (let ((r (ask s app "sign_event" (list "{\"kind\":1,\"content\":\"no\",\"tags\":[],\"created_at\":1}") :approve nil)))
      (check "sign_event, refused: no result" (list (getf r :result) (getf r :error)) '("" "rejected by the user")))
    (check "sign_event of something else: an error"
           (and (getf (ask s app "sign_event" (list "[1,2]")) :error) t) t)
    (let* ((ct (getf (ask s app "nip44_encrypt" (list (k:public-hex third) "for the third")) :result)))
      (check "nip44_encrypt: the third reads it" (nip44:nip44-decrypt third (k:public-hex user) ct) "for the third")
      (check "nip44_decrypt: back again"
             (getf (ask s app "nip44_decrypt" (list (k:public-hex third)
                                                   (nip44:nip44-encrypt third (k:public-hex user) "to the user")))
                   :result)
             "to the user"))
    (check "nip04: refused" (getf (ask s app "nip04_encrypt" (list (k:public-hex third) "x")) :error)
           "NIP-04 is not supported")
    (check "an unknown method: refused" (getf (ask s app "frobnicate" '()) :error) "unknown method frobnicate")
    (check "the summary of a sign_event"
           (let ((req (n:client-request app (n:signer-pubkey s) "sign_event"
                                        (list "{\"kind\":7,\"content\":\"+\",\"tags\":[],\"created_at\":5}"))))
             (n:request-summary (n:signer-open s req)))
           (list (format nil "Sign kind 7 for ~A..." (subseq (k:public-hex app) 0 12)) "+"))
    ;; requests that are none
    (let ((req (n:client-request app (k:public-hex third) "ping" '())))
      (check "a request to another signer: none" (n:signer-open s req) nil))
    ;; the signature is not what is checked (SIGNER-OPEN): the payload's MAC is, under the key
    ;; of this signer and the client the event names -- which a third key cannot make
    (let ((req (n:client-request app (n:signer-pubkey s) "ping" '())))
      (setf (ev:event-content req) (nip44:nip44-encrypt third (n:signer-pubkey s) "{\"id\":\"1\",\"method\":\"ping\"}"))
      (check "a payload made by another key, in the client's name: none" (n:signer-open s req) nil))
    (let ((req (n:client-request app (n:signer-pubkey s) "ping" '())))
      (setf (ev:event-content req) (nip44:nip44-encrypt app (n:signer-pubkey s) "{\"id\":\"1\",\"method\":\"ping\"}"))
      (check "the client's own payload under a stale signature: still its request"
             (n:request-method (n:signer-open s req)) "ping"))
    (check "another kind: none" (n:signer-open s (ev:build-event app 1 "hi" :tags (list (list "p" (n:signer-pubkey s))))) nil)
    (n:signer-forget-client s (k:public-hex app))
    (check "a forgotten client: refused again" (getf (ask s app "ping" '()) :action) :refuse))
  (format t "~%=== ~d passed, ~d failed ===~%" *pass* *fail*)
  (when (plusp *fail*) (error "cl-nostr NIP-46: ~d failures" *fail*))
  t)
