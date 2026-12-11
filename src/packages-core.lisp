;;;; src/packages-core.lisp — the packages of cl-nostr/core: util, keys, bech32, event,
;;;; filter.  No threads, sockets or TLS (src/packages.lisp has the rest).
;;;;
;;;; One package per concern, mirroring cl-consensus's `cl-consensus.*' scheme.
;;;; The crypto comes from the shared SECP256K1-FAST system (BIP340 Schnorr is
;;;; exactly Nostr's event-signature scheme — see natrium secp256k1/src/schnorr.lisp).

(defpackage #:cl-nostr.util
  (:use #:cl)
  (:export
   #:bytes->hex #:hex->bytes #:string->utf8 #:utf8->string
   #:sha256 #:random-bytes #:octets #:->bytes32
   ;; bounded work: nothing in a network client may be unbounded (util-threads.lisp, in
   ;; the full cl-nostr; cl-nostr/core names them and does not define them)
   #:call-with-deadline #:with-deadline #:call-in-parallel
   ;; waiting while something else delivers: a sleep, or a pump (see WAIT-STEP)
   #:wait-step))

(defpackage #:cl-nostr.keys
  (:use #:cl)
  (:local-nicknames (#:u #:cl-nostr.util)
                    (#:sch #:secp256k1-fast.schnorr))
  (:export
   #:*curve-lock*
   #:keypair #:make-keypair #:generate-keypair #:keypair-from-secret
   #:keypair-secret-key #:keypair-public-key #:keypair-p #:keypair-wipe #:secret-key-of
   #:secret-hex #:public-hex #:public-key-of-secret
   #:sign #:verify))

(defpackage #:cl-nostr.bech32
  (:use #:cl)
  (:local-nicknames (#:u #:cl-nostr.util))
  (:export
   #:encode #:decode                     ; raw 5-bit bech32 (no length limit)
   #:npub-encode #:npub-decode
   #:nsec-encode #:nsec-decode
   #:note-encode #:note-decode
   #:nprofile-encode #:nprofile-decode
   #:nevent-encode #:nevent-decode
   #:naddr-encode #:naddr-decode
   #:decode-entity                       ; dispatch on any nostr bech32 string
   #:pubkey-hex))                        ; npub / nprofile / hex -> hex

(defpackage #:cl-nostr.event
  (:use #:cl)
  (:local-nicknames (#:u #:cl-nostr.util)
                    (#:k #:cl-nostr.keys))
  (:export
   #:event #:make-event #:event-id #:event-pubkey #:event-created-at
   #:event-kind #:event-tags #:event-content #:event-sig
   #:build-event #:sign-event #:verify-event #:valid-event-p
   #:event->json #:json->event #:event->plist
   #:serialize-for-id #:compute-id
   #:tag-values #:first-tag-value #:e-tags #:p-tags
   ;; common kinds
   #:+kind-metadata+ #:+kind-text-note+ #:+kind-contacts+
   #:+kind-dm+ #:+kind-deletion+ #:+kind-reaction+))

(defpackage #:cl-nostr.filter
  (:use #:cl)
  (:local-nicknames (#:u #:cl-nostr.util))
  (:export
   #:filter #:make-filter #:filter->json #:filter-matches-p))

