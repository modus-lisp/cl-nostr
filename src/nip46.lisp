;;;; src/nip46.lisp -- NIP-46 remote signing ("Nostr Connect"), the signer's side.
;;;;
;;;; A client (an app that wants the user's signatures) and the signer (here: a bunker holding the
;;;; user's key) talk through relays in kind-24133 events: the content a NIP-44 v2 payload between
;;;; the sender's key and the other side's, of a JSON-RPC-like object --
;;;;   request   {"id": "...", "method": "...", "params": ["...", ...]}  tagged ["p", <signer>]
;;;;   response  {"id": "...", "result": "...", "error": "..."}         tagged ["p", <client>]
;;;; A client learns the signer from a bunker URI, bunker://<signer-pubkey>?relay=...&secret=..., and
;;;; opens with "connect" [<signer-pubkey>, <secret>]; the secret, once used, is spent.
;;;;
;;;; Nothing here touches the network or a screen.  SIGNER-OPEN takes an event and gives a REQUEST
;;;; (or NIL: not for this signer, forged, undecryptable, not a request); REQUEST-ACTION says what to
;;;; do with it -- :ANSWER (ping, get_public_key from a connected client), :ASK (connect, sign_event,
;;;; nip44_encrypt / nip44_decrypt: the user decides) or :REFUSE (with why); SIGNER-REPLY makes the
;;;; response event, approved or not.  The Palm's signer shows :ASK requests and replies when the
;;;; user taps; SIGNER-HANDLE does all three at once with an approval function, for a host.
;;;;
;;;; The signer's key is the user's: the remote-signer pubkey and the user pubkey are one here.
;;;; NIP-04 is not offered (it is deprecated, and its CBC needs AES).

(in-package #:cl-nostr.nip46)

(defconstant +kind-nip46+ 24133)

(defstruct (signer (:constructor %make-signer))
  "A bunker: KEYPAIR signs and decrypts; SECRET (or NIL) is what a new client's connect must
carry; CLIENTS the pubkeys (hex) that connected; RELAYS the relays the bunker URI names (where its
bridge listens -- this signer reaches none itself).  CKS caches each client's conversation key."
  keypair (secret nil) (clients '()) (relays '()) (cks '()))

(defun make-signer (keypair &key secret relays clients)
  (%make-signer :keypair keypair :secret secret :relays relays :clients clients))

(defun signer-pubkey (signer) (k:public-hex (signer-keypair signer)))

(defun signer-new-secret (signer)
  "A fresh connect secret (16 random bytes, hex), which the next bunker URI carries."
  (setf (signer-secret signer) (u:bytes->hex (u:random-bytes 16))))

(defun %url-encode (s)
  (with-output-to-string (o)
    (loop for c across s
          do (if (or (alphanumericp c) (find c "-._~"))
                 (write-char c o)
                 (loop for b across (u:string->utf8 (string c)) do (format o "%~2,'0X" b))))))

(defun bunker-uri (signer)
  "bunker://<pubkey>?relay=...&secret=... for SIGNER: what a client is given to connect."
  (with-output-to-string (o)
    (format o "bunker://~A" (signer-pubkey signer))
    (let ((sep "?"))
      (dolist (r (signer-relays signer))
        (format o "~Arelay=~A" sep (%url-encode r)) (setq sep "&"))
      (when (signer-secret signer)
        (format o "~Asecret=~A" sep (signer-secret signer))))))

(defun signer-forget-client (signer client)
  (setf (signer-clients signer) (remove client (signer-clients signer) :test #'string=)))

(defun %ck (signer client)
  "The conversation key between SIGNER and CLIENT (hex), made once and kept."
  (or (cdr (assoc client (signer-cks signer) :test #'string=))
      (let ((ck (nip44:conversation-key (signer-keypair signer) (u:hex->bytes client))))
        (push (cons client ck) (signer-cks signer))
        ck)))

;;; ---- a request ------------------------------------------------------------------------------

(defstruct request
  "A decrypted request: CLIENT its sender's pubkey (hex), ID, METHOD, PARAMS (a list of strings),
EVENT the event it came in."
  client id method params event)

(defun %string-list (v)
  (map 'list (lambda (x) (if (stringp x) x (princ-to-string x))) (or v #())))

(defun signer-open (signer event)
  "EVENT (an EVENT, or its JSON) as a REQUEST for SIGNER, or NIL when it is none: another kind,
not addressed to this signer, a payload that does not decrypt, or not a request object.
The event's id and signature are NOT checked: the NIP-44 MAC already is, under the conversation
key of this signer and the pubkey the event names -- which only that client (or this signer)
can make, so a payload that decrypts came from it whatever the signature says.  The check it
would repeat is a double scalar multiplication: 4.2 s of each request on a Palm."
  (handler-case
      (let ((e (if (stringp event) (ev:json->event event) event)))
        (when (and (eql (ev:event-kind e) +kind-nip46+)
                   (member (signer-pubkey signer) (ev:p-tags e) :test #'string-equal))
          (let* ((client (string-downcase (ev:event-pubkey e)))
                 (o (json-simple:parse (nip44:nip44-decrypt-ck (ev:event-content e) (%ck signer client))))
                 (id (gethash "id" o)) (method (gethash "method" o)))
            (when (and (stringp id) (stringp method))
              (make-request :client client :id id :method method
                            :params (%string-list (gethash "params" o)) :event e)))))
    (error () nil)))

(defun request-action (signer request)
  "What to do with REQUEST: (values :ANSWER), (values :ASK) or (values :REFUSE why)."
  (let ((m (request-method request))
        (known (member (request-client request) (signer-clients signer) :test #'string=)))
    (cond ((string= m "connect")
           (let ((given (second (request-params request))))
             (cond ((and (first (request-params request))
                         (not (string-equal (first (request-params request)) (signer-pubkey signer))))
                    (values :refuse "not this signer"))
                   (known (values :ask))
                   ((null (signer-secret signer)) (values :refuse "no connection is open: ask the signer for a new code"))
                   ((and given (string= given (signer-secret signer))) (values :ask))
                   (t (values :refuse "invalid secret")))))
          ((not known) (values :refuse "unauthorized: connect first"))
          ((member m '("ping" "get_public_key") :test #'string=) (values :answer))
          ((member m '("sign_event" "nip44_encrypt" "nip44_decrypt") :test #'string=) (values :ask))
          ((member m '("nip04_encrypt" "nip04_decrypt") :test #'string=) (values :refuse "NIP-04 is not supported"))
          (t (values :refuse (format nil "unknown method ~A" m))))))

(defun %clip (s n)
  (let ((s (substitute #\Space #\Newline s)))
    (if (> (length s) n) (concatenate 'string (subseq s 0 (- n 3)) "...") s)))

(defun request-summary (request &optional (width 60))
  "A few lines for a person deciding on REQUEST: what it asks, and of what."
  (let ((m (request-method request)) (p (request-params request))
        (who (subseq (request-client request) 0 (min 12 (length (request-client request))))))
    (cond ((string= m "connect") (list (format nil "Connect app ~A..." who)))
          ((string= m "sign_event")
           (let ((o (ignore-errors (json-simple:parse (first p)))))
             (if o
                 (list (format nil "Sign kind ~A for ~A..." (gethash "kind" o) who)
                       (%clip (or (gethash "content" o) "") width))
                 (list (format nil "Sign (unreadable event) for ~A..." who)))))
          ((string= m "nip44_encrypt")
           (list (format nil "Encrypt to ~A..." (subseq (or (first p) "") 0 (min 12 (length (or (first p) "")))))
                 (%clip (or (second p) "") width)))
          ((string= m "nip44_decrypt")
           (list (format nil "Decrypt from ~A..." (subseq (or (first p) "") 0 (min 12 (length (or (first p) "")))))))
          (t (list (format nil "~A from ~A..." m who))))))

;;; ---- the answer -----------------------------------------------------------------------------

(defun %sign-event (signer json)
  "The event JSON (an object with kind, content, tags, created_at) signed by SIGNER, as JSON."
  (let ((o (json-simple:parse json)))
    (unless (and (hash-table-p o) (integerp (gethash "kind" o)) (integerp (gethash "created_at" o))
                 (stringp (or (gethash "content" o) "")))
      (error "not an unsigned event"))
    (let ((e (ev:json->event o)))
      (ev:event->json (ev:sign-event e (signer-keypair signer))))))

(defun %result (signer request)
  "REQUEST's result string, the user having approved where that was asked."
  (let ((m (request-method request)) (p (request-params request)))
    (cond ((string= m "connect")
           (pushnew (request-client request) (signer-clients signer) :test #'string=)
           ;; the secret is spent: the next client needs a new one
           (setf (signer-secret signer) nil)
           "ack")
          ((string= m "ping") "pong")
          ((string= m "get_public_key") (signer-pubkey signer))
          ((string= m "sign_event") (%sign-event signer (first p)))
          ((string= m "nip44_encrypt")
           (nip44:nip44-encrypt (signer-keypair signer) (string-downcase (first p)) (second p)))
          ((string= m "nip44_decrypt")
           (nip44:nip44-decrypt (signer-keypair signer) (string-downcase (first p)) (second p)))
          (t (error "unknown method ~A" m)))))

(defun signer-reply (signer request approved &optional refusal)
  "The response event to REQUEST: its result when APPROVED, else an error (REFUSAL, or
\"rejected by the user\").  Signed by SIGNER, encrypted to the client, tagged with it."
  (let ((o (make-hash-table :test 'equal)))
    (setf (gethash "id" o) (request-id request))
    (if approved
        (handler-case (setf (gethash "result" o) (%result signer request))
          (error (e) (setf (gethash "result" o) "" (gethash "error" o) (princ-to-string e))))
        (setf (gethash "result" o) "" (gethash "error" o) (or refusal "rejected by the user")))
    (ev:build-event (signer-keypair signer) +kind-nip46+
                    (nip44:nip44-encrypt-ck (json-simple:stringify o) (%ck signer (request-client request)))
                    :tags (list (list "p" (request-client request))))))

(defun signer-handle (signer event &optional (approve (constantly nil)))
  "EVENT through SIGNER at once: the response event, or NIL when EVENT is no request for it.
APPROVE, a function of the REQUEST, decides what REQUEST-ACTION says to ask about."
  (let ((r (signer-open signer event)))
    (when r
      (multiple-value-bind (action why) (request-action signer r)
        (ecase action
          (:answer (signer-reply signer r t))
          (:ask (signer-reply signer r (funcall approve r)))
          (:refuse (signer-reply signer r nil why)))))))

;;; ---- the client's side ----------------------------------------------------------------------

(defun client-request (keypair signer-pubkey method params &key (id (u:bytes->hex (u:random-bytes 8))))
  "A request event from KEYPAIR to SIGNER-PUBKEY (hex): (values EVENT ID)."
  (let ((o (make-hash-table :test 'equal)))
    (setf (gethash "id" o) id (gethash "method" o) method (gethash "params" o) (coerce params 'vector))
    (values (ev:build-event keypair +kind-nip46+
                            (nip44:nip44-encrypt keypair signer-pubkey (json-simple:stringify o))
                            :tags (list (list "p" signer-pubkey)))
            id)))

(defun client-read (keypair event)
  "A response EVENT (or its JSON) to KEYPAIR: (values RESULT ERROR ID), or NIL if it is none."
  (handler-case
      (let ((e (if (stringp event) (ev:json->event event) event)))
        (when (and (eql (ev:event-kind e) +kind-nip46+) (ev:valid-event-p e))
          (let ((o (json-simple:parse (nip44:nip44-decrypt keypair (ev:event-pubkey e) (ev:event-content e)))))
            (values (gethash "result" o) (let ((er (gethash "error" o))) (and (stringp er) (plusp (length er)) er))
                    (gethash "id" o)))))
    (error () nil)))

(defun %url-decode (s)
  (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)) (i 0))
    (loop while (< i (length s))
          do (let ((c (char s i)))
               (cond ((and (char= c #\%) (<= (+ i 3) (length s)))
                      (vector-push-extend (parse-integer s :start (+ i 1) :end (+ i 3) :radix 16) out)
                      (incf i 3))
                     (t (loop for b across (u:string->utf8 (string c)) do (vector-push-extend b out))
                        (incf i)))))
    (u:utf8->string (coerce out '(simple-array (unsigned-byte 8) (*))))))

(defun parse-bunker-uri (uri)
  "bunker://PUBKEY?relay=R&secret=S as (values PUBKEY RELAYS SECRET)."
  (let ((pre "bunker://"))
    (unless (and (> (length uri) (length pre)) (string-equal pre uri :end2 (length pre)))
      (error "not a bunker URI: ~A" uri))
    (let* ((rest (subseq uri (length pre))) (q (position #\? rest))
           (pubkey (string-downcase (subseq rest 0 q))) (relays '()) (secret nil))
      (when q
        (loop for part in (let ((parts '()) (start (1+ q)))
                            (loop for amp = (position #\& rest :start start)
                                  do (push (subseq rest start amp) parts)
                                     (if amp (setq start (1+ amp)) (return)))
                            (nreverse parts))
              do (let ((eq (position #\= part)))
                   (when eq
                     (let ((key (subseq part 0 eq)) (val (%url-decode (subseq part (1+ eq)))))
                       (cond ((string= key "relay") (push val relays))
                             ((string= key "secret") (setq secret val))))))))
      (values pubkey (nreverse relays) secret))))
