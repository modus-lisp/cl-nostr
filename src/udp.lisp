;;;; src/udp.lisp — one signed event as one UDP datagram; UDP subscriptions back.
;;;;
;;;; The UDP path of the relay protocol (beacon's --udp-port; the design is
;;;; laantungir's "UDP nostr").  The event's own signature stands in for a handshake,
;;;; so the sender opens nothing and expects nothing.  A relay does not reply to a
;;;; datagram on any path -- accepted, refused or malformed -- so PUBLISH-DATAGRAM can
;;;; report that the bytes left this host, never that the event was stored.  Use the
;;;; WebSocket publish when the answer matters.
;;;;
;;;; The encrypted form (ENCRYPTED-DATAGRAM, PUBLISH-DATAGRAM-ENCRYPTED) seals the
;;;; event to the relay's public key: the datagram is a fresh ephemeral x-only pubkey
;;;; (32 bytes) then a NIP-44 v2 payload, so a passive observer learns neither the
;;;; content nor the author.  The relay opens it with its secret (beacon's
;;;; --udp-secret); OPEN-DATAGRAM is the receiving side, for tests and other relays.
;;;;
;;;; The socket is cl-transport/sockets' (portable across SBCL and modus), so this
;;;; file has no socket code of its own.

(in-package #:cl-nostr.udp)

(defconstant +max-datagram+ 1472
  "Ethernet's 1500 less the IPv4 and UDP headers: the largest datagram that crosses
the path unfragmented.")

(define-condition datagram-too-large (error)
  ((size :initarg :size :reader datagram-size))
  (:report (lambda (c s)
             (format s "event is ~d bytes; a UDP datagram carries at most ~d unfragmented"
                     (datagram-size c) +max-datagram+))))

(defun event->datagram (event)
  "The octets to send for EVENT: its JSON, UTF-8 encoded.  Signals DATAGRAM-TOO-LARGE
rather than return bytes the path would fragment (and a relay would drop)."
  (let ((octets (u:string->utf8 (ev:event->json event))))
    (when (> (length octets) +max-datagram+)
      (error 'datagram-too-large :size (length octets)))
    octets))

(defun %send-datagram (host port octets)
  (let ((ep (cl-transport.sockets:udp-open :host "0.0.0.0")))   ; the wildcard: loopback cannot send off-host
    (unwind-protect
         (unless (eq :ok (cl-transport.sockets:udp-send ep host port octets))
           (error "could not send a datagram to ~a:~d" host port))
      (cl-transport.sockets:udp-close ep))))

(defun publish-datagram (host port event)
  "Send EVENT to HOST:PORT as one datagram and return its id.  Nothing is read back:
the relay answers no datagram, so this proves only that the bytes were handed to the
network.  HOST is a dotted quad or a name.  The event is in the clear; see
PUBLISH-DATAGRAM-ENCRYPTED."
  (%send-datagram host port (event->datagram event))
  (ev:event-id event))

(defun encrypt-datagram (ephemeral event relay-pubkey-hex)
  "EVENT sealed to RELAY-PUBKEY-HEX as one datagram: the ephemeral keypair's x-only
pubkey (32 bytes), then the NIP-44 v2 payload of the event's JSON, under the conversation
key between the ephemeral secret and the relay.  EPHEMERAL is used as given; see
ENCRYPTED-DATAGRAM, which makes a fresh one.  Signals DATAGRAM-TOO-LARGE past the bound."
  (let* ((payload (gossamer:with-fixed-scratch ((conversation :octets 32))
                    (nip44::%conversation-key-into ephemeral (u:hex->bytes relay-pubkey-hex) conversation)
                    (nip44:nip44-encrypt-octets-with-nonce
                     (u:string->utf8 (ev:event->json event)) conversation (u:random-bytes 32))))
         (octets (concatenate '(simple-array (unsigned-byte 8) (*))
                              (u:hex->bytes (k:public-hex ephemeral)) payload)))
    (when (> (length octets) +max-datagram+)
      (error 'datagram-too-large :size (length octets)))
    octets))

(defun encrypted-datagram (event relay-pubkey-hex)
  "ENCRYPT-DATAGRAM under a fresh ephemeral key.  The key's pubkey must not begin with
'{' (0x7b): the relay tries plaintext JSON first, and an encrypted datagram opening with
that byte would be taken for one.  The relay copes either way; the rule is applied here
as well, so a sender never produces the ambiguous case."
  (loop (let* ((ephemeral (k:generate-keypair))
               (octets (unwind-protect (encrypt-datagram ephemeral event relay-pubkey-hex)
                         (k:keypair-wipe ephemeral))))
          (unless (= (aref octets 0) #x7b) (return octets)))))

(defun publish-datagram-encrypted (host port event relay-pubkey-hex)
  "PUBLISH-DATAGRAM, NIP-44 encrypted to the relay's public key: a passive observer sees
an ephemeral key and random bytes, not the event.  Returns the event id."
  (%send-datagram host port (encrypted-datagram event relay-pubkey-hex))
  (ev:event-id event))

(defun open-datagram (relay-keypair datagram)
  "The plaintext octets of an encrypted DATAGRAM, opened with the relay's keypair.  The
receiving side of ENCRYPTED-DATAGRAM.  Signals on any framing, key or MAC failure."
  (gossamer:with-fixed-scratch ((conversation :octets 32))
    (nip44::%conversation-key-into relay-keypair (subseq datagram 0 32) conversation)
    (nip44:nip44-decrypt-octets conversation (subseq datagram 32))))

;;; ---- UDP subscriptions --------------------------------------------------------------
;;; The way back (beacon's udp-sub.lisp; its README, "UDP subscriptions").  The client
;;; sends a signed request -- filters and a lifetime -- and the relay answers once with
;;; a CHALLENGE sealed to the request's key.  Echoed in the next request, the challenge
;;; proves the client is at the address the datagram came from; the relay then answers
;;; SUBSCRIBED and sends every new matching event as one datagram sealed to the key.
;;; The client renews at half the lifetime, which also keeps a NAT mapping open.
;;; Everything here runs on the caller's thread, inside UDP-NEXT-EVENT: there is no
;;; thread of its own.

(defconstant +subscription-kind+ 20444 "The kind of a UDP subscription request.")

(defstruct (udp-subscription (:constructor %make-udp-subscription))
  endpoint peer keypair filters ttl relay-pubkey
  (challenge nil)                       ; the relay's last challenge, echoed in requests
  (next-request 0)                      ; universal time the next request is due
  (live-p nil))                         ; the relay last answered SUBSCRIBED (ttl > 0)

(defun %request (sub ttl)
  "Send a request for SUB lasting TTL seconds (0 cancels)."
  (let* ((tags (append (list (list "ttl" (princ-to-string ttl)))
                       (when (udp-subscription-challenge sub)
                         (list (list "challenge" (udp-subscription-challenge sub))))))
         (content (format nil "[~{~a~^,~}]" (mapcar #'flt:filter->json (udp-subscription-filters sub))))
         (e (ev:build-event (udp-subscription-keypair sub) +subscription-kind+ content :tags tags))
         (relay (udp-subscription-relay-pubkey sub)))
    (cl-transport.sockets:udp-peer-write (udp-subscription-peer sub)
                                         (if relay (encrypted-datagram e relay) (event->datagram e)))))

(defun udp-subscribe (host port keypair filters &key relay-pubkey (ttl 300))
  "Ask the relay at HOST:PORT for every new event matching FILTERS (a list of
cl-nostr filters), sealed to KEYPAIR, for TTL seconds at a time.  With RELAY-PUBKEY
(hex) the request itself is sealed to the relay too.  Returns a UDP-SUBSCRIPTION:
call UDP-NEXT-EVENT to answer the relay's challenge, renew, and take events."
  (let* ((ep (cl-transport.sockets:udp-open :host "0.0.0.0"))
         (sub (%make-udp-subscription
               :endpoint ep :peer (cl-transport.sockets:udp-peer-handle ep host port)
               :keypair keypair :filters filters :ttl ttl :relay-pubkey relay-pubkey)))
    (%request sub ttl)
    (setf (udp-subscription-next-request sub) (+ (get-universal-time) 2))
    sub))

(defun udp-subscription-local-port (sub)
  (cl-transport.sockets:udp-local-port (udp-subscription-endpoint sub)))

(defun %relay-message (sub datagram)
  "The relay's message in DATAGRAM opened with SUB's key, as a parsed JSON array, or NIL."
  (ignore-errors
   (let ((v (json-simple:parse (u:utf8->string (open-datagram (udp-subscription-keypair sub) datagram)))))
     (and (vectorp v) (plusp (length v)) v))))

(defun udp-next-event (sub &key (timeout 5) (verify t))
  "The next event the relay delivers to SUB, or NIL when none arrives in TIMEOUT
seconds.  Meanwhile it answers challenges and renews.  With VERIFY (the default) an
event whose id or signature does not check out is dropped: a sealed datagram proves
only that its sender knew SUB's public key."
  (let ((deadline (+ (get-internal-real-time) (* timeout internal-time-units-per-second))))
    (loop
      (let ((now (get-universal-time)) (ttl (udp-subscription-ttl sub)))
        (when (>= now (udp-subscription-next-request sub))
          (%request sub ttl)
          ;; not yet live: ask again soon (a datagram may have been lost); live: at half the TTL
          (setf (udp-subscription-next-request sub)
                (+ now (if (udp-subscription-live-p sub) (max 1 (floor ttl 2)) 2))))
        (let ((until (min deadline
                          (+ (get-internal-real-time)
                             (* (max 0 (- (udp-subscription-next-request sub) now)) internal-time-units-per-second)))))
          (multiple-value-bind (datagram status)
              (cl-transport.sockets:udp-peer-read (udp-subscription-peer sub) until)
            (when (eq status :eof) (return nil))
            (when (eq status :ok)
              (let ((m (%relay-message sub datagram)))
                (when (and m (= (length m) 2))
                  (let ((what (aref m 0)))
                    (cond
                      ((and (equal what "CHALLENGE") (stringp (aref m 1)))
                       (unless (equal (aref m 1) (udp-subscription-challenge sub))
                         (setf (udp-subscription-challenge sub) (aref m 1))
                         (%request sub ttl)))
                      ((and (equal what "SUBSCRIBED") (integerp (aref m 1)))
                       (setf (udp-subscription-live-p sub) (plusp (aref m 1)))
                       (when (plusp (aref m 1))
                         (setf (udp-subscription-next-request sub)
                               (+ (get-universal-time) (max 1 (floor (aref m 1) 2))))))
                      ((equal what "EVENT")
                       (let ((e (ignore-errors (ev:json->event (aref m 1)))))
                         (when (and e (or (not verify) (ev:valid-event-p e)))
                           (return e)))))))))))
        (when (>= (get-internal-real-time) deadline) (return nil))))))

(defun udp-unsubscribe (sub)
  "Cancel SUB at the relay (one datagram, not answered unless the relay had it) and close
its socket."
  (ignore-errors (%request sub 0))
  (cl-transport.sockets:udp-close (udp-subscription-endpoint sub)))
