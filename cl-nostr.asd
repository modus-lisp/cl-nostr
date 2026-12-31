;;;; cl-nostr.asd

(defsystem "cl-nostr/core"
  :description "cl-nostr's core: keys, BIP340-signed NIP-01 events, NIP-19 bech32 entities
                and NIP-01 filters -- no relay, threads, sockets or TLS.  For a board that
                reaches relays some other way (the Palm, through a bridge)."
  :version "0.1.0"
  :author "ynniv"
  :license "MIT"
  :depends-on ("natrium/secp256k1"   ; BIP340 Schnorr (and natrium/core: SHA-256, random)
               "json-simple")        ; JSON: events
  :serial t
  :components
  ((:module "src"
    :serial t
    :components
    ((:file "packages-core") ; util, keys, bech32, event, filter
     (:file "util")       ; hex, utf-8, sha-256, random
     (:file "keys")       ; secret/public keys, Schnorr sign/verify (over natrium/secp256k1)
     (:file "bech32")     ; NIP-19 bech32 entities (npub/nsec/note + TLV nprofile/nevent/naddr)
     (:file "event")      ; NIP-01 event: canonical serialization, id, sign, verify, JSON
     (:file "filter"))))) ; NIP-01 subscription filters

(defsystem "cl-nostr/blossom-fs"
  :description "A Blossom server as a read-only filesystem for modus's CAB-MOUNT: listings
                by pubkey, blobs checked against their hash.  Small on purpose: a desk
                mounts it without the rest of cl-nostr."
  :version "0.1.0"
  :author "ynniv"
  :license "MIT"
  :depends-on ("cl-nostr/core" "seal/http")
  :components ((:module "src" :components ((:file "blossom-fs")))))

(defsystem "cl-nostr/release"
  :description "Software released in signed events (kind 30078: name, build, SHA-256, servers), and whose
                releases a machine takes: its owners', those of keys an owner lists, and optionally the key
                that signed what it was installed from.  No network of its own."
  :version "0.1.0"
  :author "ynniv"
  :license "MIT"
  :depends-on ("cl-nostr/core")
  :serial t
  :components ((:module "src" :serial t
                :components ((:file "packages-release") (:file "release")))))

(defsystem "cl-nostr/nip44"
  :description "NIP-44 v2 encrypted payloads (secp256k1 ECDH -> HKDF -> ChaCha20 + HMAC-SHA256,
                base64) on cl-nostr/core and natrium/chacha20 alone."
  :version "0.1.0"
  :author "ynniv"
  :license "MIT"
  :depends-on ("cl-nostr/core" "natrium/chacha20")
  :serial t
  :components
  ((:module "src"
    :serial t
    :components ((:file "packages-nip44")
                 (:file "nip44")))))

(defsystem "cl-nostr/nip46"
  :description "NIP-46 remote signing: the signer's side (a bunker that decides, on requests it is
                handed, and answers in events it does not send itself) and the client's few calls.
                On cl-nostr/nip44 alone: a board whose bridge does the relays (the Palm)."
  :version "0.1.0"
  :author "ynniv"
  :license "MIT"
  :depends-on ("cl-nostr/nip44")
  :serial t
  :components
  ((:module "src"
    :serial t
    :components ((:file "packages-nip46")
                 (:file "nip46")))))

(defsystem "cl-nostr"
  :description "A from-scratch Nostr client in Common Lisp — NIP-01 events
                (BIP340-signed), NIP-19 bech32 entities, and a WebSocket relay
                pool for publishing and subscribing."
  :version "0.1.0"
  :author "ynniv"
  :license "MIT"
  :depends-on ("cl-nostr/core"       ; keys, events, bech32, filters
               "cl-nostr/nip44"      ; NIP-44 v2 payloads
               "cl-nostr/nip46"      ; NIP-46 remote signing
               "cl-nostr/release"    ; signed releases and whose are taken
               "natrium"             ; the rest of natrium (NIP-59 and the ratchet's primitives)
               "seal/http"           ; HTTP over seal's TLS  (was: dexador -> cl+ssl)
               "cl-base64"           ; base64 for Blossom's authorization header
               "json-simple"      ; JSON: relay messages + events
               "seal/websocket"      ; WebSocket client (wss:// relays), on seal's TLS
               "bordeaux-threads"    ; locks
               "bobbin"              ; copying channels: a relay's I/O thread <-> its owner
               "cl-transport/sockets") ; UDP datagrams (publish-datagram); SBCL and modus
  :serial t
  :components
  ((:module "src"
    :serial t
    :components
    ((:file "packages")   ; the rest of the packages (packages-core.lisp has core's)
     (:file "util-threads") ; deadlines and parallel calls; the curve's lock
     (:file "relay")      ; one relay: its I/O thread, REQ/EVENT/CLOSE, message dispatch
     (:file "udp")        ; one event as one UDP datagram; UDP subscriptions back
     (:file "pool")     ; high-level multi-relay client: publish + subscribe across relays
     (:file "nip59")      ; NIP-59 gift wrap / NIP-17 private DMs (rumor -> seal -> wrap)
     (:file "double-ratchet") ; Nostr Double Ratchet (yakihonne "Secure DMs", kind-1060)
     (:file "blossom")    ; Blossom blob upload/download (BUD-01/02, kind-24242 auth)
     (:file "nsite")      ; nsite: publish AND resolve a static site on Nostr (NIP-5A, kind-15128)
     (:file "nip05")      ; NIP-05: resolve name@domain -> pubkey (DNS-based identifiers)
     (:file "cli"))))     ; the cl-nostr command (bin/cl-nostr): MAIN returns an exit code
  :in-order-to ((test-op (test-op "cl-nostr/test"))))

(defsystem "cl-nostr/test"
  :depends-on ("cl-nostr")
  :components ((:module "inspect"
               :serial t
               :components ((:file "offline-test")
                            (:file "nip46-test")     ; a bunker and a client, no relay
                            (:file "release-test")  ; whose releases a machine takes
                            (:file "fake-relay")    ; a NIP-01 relay on 127.0.0.1, for tests
                            (:file "pool-test")     ; the pool against it
                            (:file "cli-test"))))   ; bin/cl-nostr's arguments, in the image
  ;; Each RUN signals an error on a failure: test-op ignores what PERFORM returns.
  :perform (test-op (o c) (uiop:symbol-call :cl-nostr.test :run)
                          (uiop:symbol-call :cl-nostr.nip46-test :run)
                          (uiop:symbol-call :cl-nostr.release-test :run)
                          (uiop:symbol-call :cl-nostr.pool-test :run)
                          (uiop:symbol-call :cl-nostr.cli-test :run)))
