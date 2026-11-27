#!/usr/bin/env sh
# inspect/run-all.sh — the offline gate (no network): NIP-19, NIP-01 events,
# Schnorr sign/verify, TLV, filters; then the pool against a fake relay on 127.0.0.1.  Points ASDF at this tree plus a sibling
# secp256k1-fast checkout (or one already in ~/quicklisp/local-projects).
set -e
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export CL_SOURCE_REGISTRY="(:source-registry (:tree \"$here\") (:tree \"$here/..\") :inherit-configuration)"
exec sbcl --non-interactive \
  --eval '(require :asdf)' \
  --eval '(handler-bind ((warning (function muffle-warning))) (asdf:load-system "cl-nostr/test"))' \
  --eval '(uiop:quit (if (and (ignore-errors (cl-nostr.test:run)) (ignore-errors (cl-nostr.pool-test:run))) 0 1))'
