;;;; src/packages-nip44.lisp -- cl-nostr/nip44's package: NIP-44 v2 payloads on cl-nostr/core,
;;;; natrium/chacha20 and a base64 of its own, so a board with no relay of its own (the Palm's
;;;; signer) carries encryption without the client.

(defpackage #:cl-nostr.nip44
  (:use #:cl)
  (:local-nicknames (#:u #:cl-nostr.util)
                    (#:secp #:secp256k1-fast)
                    (#:sch #:secp256k1-fast.schnorr)
                    (#:na #:natrium))
  (:export
   #:conversation-key #:nip44-encrypt #:nip44-decrypt
   #:nip44-encrypt-with-nonce #:nip44-encrypt-ck #:nip44-decrypt-ck
   #:nip44-encrypt-octets-with-nonce #:nip44-decrypt-octets
   #:calc-padded-len
   #:base64-encode #:base64-decode))
