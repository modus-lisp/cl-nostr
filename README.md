# cl-nostr

A from-scratch **Nostr client in Common Lisp.**

It builds and signs **NIP-01 events** (BIP340 Schnorr over secp256k1), gets the
**canonical event-id serialization byte-exact** (verified against real published
events), encodes and decodes the **NIP-19** bech32 entity family
(`npub`/`nsec`/`note` + the TLV `nprofile`/`nevent`/`naddr`), and talks the
relay protocol over **WebSocket** (`wss://`) — a relay connection with
subscriptions, plus a **relay pool** that fans publish/subscribe out across many
relays and de-duplicates the merged stream.

Like its sibling [cl-consensus](../cl-consensus), the point of difference is that
**nothing here wraps a reference client** — the event model, the canonical
serialization, NIP-19 bech32/TLV, and the relay protocol are all implemented in
Lisp. The crypto is the shared, independently-derived
[natrium](https://github.com/modus-lisp/natrium) — its `natrium/secp256k1` (once
secp256k1-fast), whose BIP340 Schnorr *is* Nostr's event-signature scheme.

## ⚠️ Status & disclaimer

Research / educational software. The crypto's secret operations (key generation
and Schnorr signing) are now constant-time on the x86-64/arm64 backend, but only
at the algorithm + field-arithmetic level — a GC'd runtime gives no formal
microarchitectural guarantee. Still unaudited; treat as educational. No warranty
(see [LICENSE](LICENSE)).

## What works

- **Keys** — generate / restore a keypair; x-only public keys; `npub`/`nsec`.
- **Events (NIP-01)** — build → canonical-serialize → SHA-256 id → Schnorr-sign;
  verify (id-match **and** signature); JSON in/out; tag helpers (`e`/`p`/…).
  The canonical serializer is **byte-exact** — recomputed ids match real events,
  including multibyte-UTF-8 content.
- **NIP-19** — bech32 codec (no length cap) for `npub`/`nsec`/`note` and the TLV
  entities `nprofile`/`nevent`/`naddr`, with a `decode-entity` dispatcher.
- **Filters (NIP-01)** — ids/authors/kinds/`#`-tags/since/until/limit/search,
  JSON serialization, and local matching (prefix match for ids/authors).
- **UDP datagrams** — `publish-datagram` sends one signed event as one UDP
  datagram (beacon's `--udp-port`; laantungir's "UDP nostr" design), and
  `publish-datagram-encrypted` seals it to the relay's public key with NIP-44 v2,
  under an ephemeral key that is sent in the clear as the datagram's first 32 bytes
  (beacon's `--udp-secret`). Nothing is read back: the relay answers no datagram,
  so this proves the bytes left the host, not that the event was stored.
  `event->datagram` and the encrypted form refuse anything over 1472 bytes, the
  largest unfragmented frame.
  **UDP subscriptions** bring events back the same way: `udp-subscribe` sends a
  signed request (kind 20444: filters and a TTL), answers the relay's
  return-routability challenge, and renews at half the TTL. `udp-next-event` then
  returns each new matching event, which the relay seals to the request's key one
  datagram at a time, and drops any event whose signature does not verify.
  `udp-unsubscribe` cancels. Everything runs on the caller's thread; see beacon's
  README, "UDP subscriptions".
- **Relay** — `wss://` connect (TLS via seal), `REQ`/`EVENT`/`CLOSE`, and
  dispatch of `EVENT`/`EOSE`/`OK`/`NOTICE`/`CLOSED` to per-subscription callbacks.
  Each relay's socket belongs to an I/O thread of its own, which moves text over
  bobbin channels; nothing is shared between threads, so the same code runs on SBCL
  and on modus.  Callbacks run either on the thread that pumps (`relay:pump`; every
  cl-nostr wait pumps) or, with `:deliver :thread`, on a delivery thread of the
  subscription's own (see `src/relay.lisp`).
- **Pool** — connect to many relays in parallel (timeout-bounded so one slow
  relay can't stall the rest); relays are pinged, reconnected and re-subscribed by
  their I/O threads, and a relay down at start keeps being tried; `pool-publish`,
  `pool-subscribe` (deduplicated; delivered on its own thread by default, so nobody
  has to pump), `pool-unsubscribe`, and a blocking `fetch-events` that waits for
  `EOSE`/timeout. `pool-publish-sync`
  **waits for each relay's `OK`** and hands back a `relay-ack` per relay — the only
  evidence an event was really published (see below).
- **Websites (nsite / NIP-5A + Blossom BUD-01/02)** — publish a static site to
  Nostr and resolve one back from nothing but an `npub` and a path.

## Software released in signed events

`cl-nostr/release` says what a release is and whose are taken. A release is an event of kind 30078:
a name, a build number, the SHA-256 and size of what is released, and the Blossom servers that have
it. `make-trust` takes the machine's owners (public keys), and `choose-release` the events relays
gave, and answers the newest release the trust covers, or why there is none.

- An owner's releases are taken, and those of the keys an owner lists in an event of kind 30000 with
  `d` = `modus/releasers`. One step only, and a follow counts for nothing.
- `:root` adds the key that signed what the machine was installed from.
- `:signers 2` asks for two different keys that released the same bytes as the same build.
- An older list never replaces a newer one, so a relay cannot bring back a key that was struck out.
  The machine keeps the lists (`trust-lists`).

It goes to no network, keeps nothing, and names no key, relay or server. vessel's desk uses it
(`src/pc-live.lisp`), and `boot/release.lisp` in kiln signs and publishes.

## Publishing is partial, so the API reports instead of returning a boolean

Two things go wrong constantly when you publish to other people's infrastructure,
and both are silent:

**A send that vanishes.** A WebSocket whose socket has died swallows the frame
without signalling, and a script that publishes and exits has exited before any
relay answered. The relay's `OK` is the *only* evidence. `pool-publish-sync` waits
for it, re-sends to anything still quiet (reconnecting a dropped relay first — a
re-send is free, relays dedupe by event id), and reports per relay: `:accepted`,
`:rejected`, `:no-reply`, `:send-failed`, `:unreachable`.

**A request that never returns.** Some servers don't refuse, they just never
answer; an HTTP read-timeout bounds one read, not the whole request. Every Blossom
request here is bounded from outside (`*blossom-timeout*`), and a fan-out bounds
each server separately, so one hung mirror can't strand the publish.

Neither a refusing relay nor a down mirror is an error — that's a normal publish —
so `nsite-publish` returns a **report** you can interrogate rather than a boolean:

```lisp
(multiple-value-bind (npub report)
    (cl-nostr.nsite:nsite-publish
     '("wss://relay.damus.io" "wss://nos.lol")           ; or an existing pool
     '("https://cdn.hzrd149.com" "https://blossom.primal.net")
     *kp*
     (list (cons "/index.html" "<!doctype html><p>hi")
           (cons "/" "<!doctype html><p>hi"))            ; same bytes: uploaded ONCE
     :title "my site")
  (cl-nostr.nsite:report-stored-p    report)   ; every blob reached >=1 server?
  (cl-nostr.nsite:report-published-p report)   ; >=1 relay accepted the manifest?
  (cl-nostr.nsite:report-problems    report)   ; => () when all is well
  npub)                                        ; => "npub1..." — the site's address
```

It also publishes the two discovery lists a gateway needs (**kind 10002** relays,
**kind 10063** Blossom servers), and it will *refuse* to publish a manifest naming
a blob that no server accepted — a manifest pointing at bytes nobody holds is how
a live site goes dark.

## Resolving needs only an npub and a path

The client half. No secret, nothing local:

```lisp
(let ((r (cl-nostr.nsite:nsite-resolve nil "npub1..." "/")))
  (cl-nostr.nsite:resolution-status       r)   ; :ok | :no-manifest | :no-path | :no-blob
  (cl-nostr.nsite:resolution-matched-path r)   ; "/index.html" — "/" is a directory
  (cl-nostr.nsite:resolution-bytes        r))  ; verified against the hash
```

`resolution-status` names the **first hop that broke**, which is the question worth
asking when a site looks stale: the npub published nothing, the site lacks that
path, or no mirror would hand over the blob. Bodies are checked against their
SHA-256 — the address *is* the hash — so a mirror serving the wrong bytes is a
failure, not a result. Legacy **kind 34128** per-path pointers are read as a
fallback when the kind-15128 manifest has no answer, because some gateways still
serve them and ignoring them would report "not found" for a path that is in fact
live; `resolution-source` says which format answered.

## Layout

```
cl-nostr.asd            ASDF system
src/
  packages              package + nickname layout
  util                  hex / UTF-8 / SHA-256 / randomness
  keys                  keypair, npub/nsec, Schnorr sign/verify (over natrium/secp256k1)
  bech32                NIP-19: bech32 codec + simple & TLV entities
  event                 NIP-01: canonical serialization, id, sign, verify, JSON
  filter                NIP-01 subscription filters (JSON + local matching)
  relay                 one relay: its I/O thread, REQ/EVENT/CLOSE, message dispatch
  udp                   one event as one UDP datagram (publish-datagram); UDP subscriptions
  pool                  multi-relay client: publish + subscribe + fetch + per-relay acks
  nip44/nip59/…         NIP-44 encryption, NIP-59 gift wrap, Double Ratchet
  blossom               Blossom BUD-01/02 blobs: bounded upload/download, fan-out
  nsite                 NIP-5A websites: publish (with a report) and resolve
  nip05                 NIP-05: name@domain -> pubkey
  cli                   the cl-nostr command: MAIN returns an exit code
inspect/
  offline-test.lisp     the offline gate (NIP-19/NIP-01 spec + real-world vectors)
  fake-relay.lisp       a NIP-01 relay on 127.0.0.1, for tests
  pool-test.lisp        the pool against it: publish, subscribe, reconnect, close
  cli-test.lisp         the command's arguments and usage, in the image
bin/
  cl-nostr              demo: stream the live global feed, verifying each note
  test                  every test above
```

## Dependencies

Pure SBCL + Quicklisp libs (`cl-base64`, `bordeaux-threads`) plus these
modus-lisp siblings that aren't on Quicklisp: **`natrium`** (secp256k1 Schnorr +
ECDH, SHA-256, HMAC, HKDF, ChaCha20, secure random),
**`seal`** (TLS, HTTP, WebSocket), **`json-simple`** (JSON), **`bobbin`** (copying
channels between threads) and **`cl-transport`**
(its `sockets` system: UDP on sb-bsd-sockets, portable to modus). No FFI. Put them where ASDF can find them — sibling
checkouts beside this one are found by `bin/test` and `bin/cl-nostr`, or symlink them in:

```sh
ln -s /path/to/natrium        ~/quicklisp/local-projects/natrium
ln -s /path/to/seal           ~/quicklisp/local-projects/seal
ln -s /path/to/json-simple    ~/quicklisp/local-projects/json-simple
ln -s /path/to/cl-transport   ~/quicklisp/local-projects/cl-transport
ln -s /path/to/cl-nostr       ~/quicklisp/local-projects/cl-nostr
```

## Quick start

```lisp
(ql:quickload "cl-nostr")

;; an identity
(defparameter *kp* (cl-nostr.keys:make-keypair))
(cl-nostr.bech32:npub-encode (cl-nostr.keys:public-hex *kp*))   ; => "npub1..."

;; connect a pool and read the global feed
(defparameter *pool* (cl-nostr.pool:make-pool '("wss://relay.damus.io")))
(cl-nostr.pool:fetch-events
 *pool* (cl-nostr.filter:make-filter :kinds '(1) :limit 5))     ; => (event ...)

;; build, sign, and publish a note
(let ((note (cl-nostr.event:build-event *kp* 1 "hello from cl-nostr")))
  (cl-nostr.pool:pool-publish
   *pool* note
   :on-ok (lambda (relay ok msg)
            (format t "~a: ~:[rejected~;accepted~] ~a~%"
                    (cl-nostr.relay:relay-url relay) ok msg))))
```

Run the tests (offline; about 10 seconds):

```sh
bin/test
# cl-nostr: every test passed
```

Stream the live global feed (generates a throwaway identity, or pass an `nsec1…`):

```sh
bin/cl-nostr            # bin/cl-nostr --help for the options
```

Both are Lisp files that run on `$LISP` (default `sbcl`): `LISP=modus bin/test`.  In a
running image, `(cl-nostr.cli:main '("--help"))` is the same command without a process.

## Validation

`inspect/offline-test.lisp` checks the pure layers against **published vectors**:

- the **NIP-44 v2 vectors** (`inspect/nip44.vectors.json`, from paulmillr/nip44):
  padding, all 35 conversation keys, the message keys, the encryptions
  byte-exact under the vector's own nonce, the long messages by hash, and every
  payload that must be refused. Before this, `nip44.lisp` claimed validation
  against those vectors, but nothing in the gate ran them;
- the **NIP-19 spec** examples (`npub`/`nsec` round-trips, `nsec → npub`
  derivation, the canonical `nprofile` TLV);
- the real-world **"Walled gardens"** kind-1 event (fiatjaf) — its id is
  recomputed byte-for-byte and its Schnorr signature verified;
- sign/verify round-trips (incl. a tamper check) and filter matching;
- nsite manifest construction and path/hash tag round-trips, the gateway
  directory-index rule, and the partial-outcome reporting (a publish where one
  mirror timed out and one relay refused is a *success*; zero acceptances is not);
- **concurrent signing** — `secp256k1-fast` keeps mutable state across a scalar
  multiplication, so `cl-nostr.keys` serializes every call into it. Without that
  lock, 77 of 80 concurrent signatures signalled and the 3 that returned were
  silently *invalid* — which looks exactly like a bad key to a relay.

End to end, `bin/cl-nostr` connects to live relays and verifies the
signature of every note it streams.

## License

MIT.
