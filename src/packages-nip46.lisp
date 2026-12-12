;;;; src/packages-nip46.lisp -- cl-nostr/nip46's package: NIP-46 remote signing, the signer's side
;;;; (a bunker: requests in, answers out, nothing on the network) and enough of the client's to
;;;; talk to one.

(defpackage #:cl-nostr.nip46
  (:use #:cl)
  (:local-nicknames (#:u #:cl-nostr.util)
                    (#:k #:cl-nostr.keys)
                    (#:ev #:cl-nostr.event)
                    (#:nip44 #:cl-nostr.nip44))
  (:export
   #:+kind-nip46+
   ;; the signer
   #:signer #:make-signer #:signer-keypair #:signer-pubkey #:signer-secret #:signer-clients
   #:signer-relays #:signer-new-secret #:bunker-uri #:signer-forget-client
   #:signer-open #:request-action #:signer-reply #:signer-handle
   #:request #:request-client #:request-id #:request-method #:request-params
   #:request-event #:request-summary
   ;; the client
   #:client-request #:client-read #:parse-bunker-uri))
