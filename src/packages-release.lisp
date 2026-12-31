;;;; src/packages-release.lisp -- cl-nostr/release's package.

(defpackage #:cl-nostr.release
  (:use #:cl)
  (:local-nicknames (#:ev #:cl-nostr.event)
                    (#:f #:cl-nostr.filter))
  (:export
   #:+kind-release+ #:+kind-list+ #:*releasers*
   ;; one release
   #:read-release #:release-tags #:releasers-tags
   ;; whose releases
   #:trust #:make-trust #:trust-owners #:trust-root #:trust-signers #:trust-lists
   #:trust-list #:trust-keys #:trust-why
   ;; what the relays are asked, and what of their answers is taken
   #:release-filters #:choose-release))
