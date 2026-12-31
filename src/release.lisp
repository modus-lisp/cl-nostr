;;;; src/release.lisp -- software released in signed events, and whose releases a machine takes.
;;;;
;;;; A RELEASE is an event of kind 30078, addressable, so a relay keeps the last one of each key:
;;;;   ["d" NAME] ["build" N] ["x" SHA-256] ["size" BYTES] ["server" URL] ...
;;;; its content a line for the screen.  NAME says what it is for; the bytes, on any of the servers, are
;;;; those that hash to SHA-256.  (vessel's Palm reads the same event: tools/palm/signer/release.lisp.)
;;;;
;;;; WHOSE.  A machine has OWNERS, public keys its settings name.  It takes a release signed by
;;;;   - an owner;
;;;;   - a key an owner LISTS as a releaser, in an event of kind 30000 with ["d" "modus/releasers"] and
;;;;     a ["p" KEY] for each.  One step: a listed key's own lists count for nothing.  That an owner
;;;;     follows somebody counts for nothing either: a follow is an interest, not a right to run code here;
;;;;   - ROOT, the key that signed what the machine was installed from, only where its settings say so.
;;;; SIGNERS asks for more than one: that many different keys must have released the same bytes as the
;;;; same build.
;;;;
;;;; RELAYS AND SERVERS ARE NOT TRUSTED.  All a relay can do with truly signed events is hold them back or
;;;; bring back old ones.  A build is taken only if it is greater than the one here.  An owner's list is
;;;; taken only if it is newer than the last one seen, which the machine must keep (TRUST-LISTS, events
;;;; as they came), or a key the owner has struck out is let back in by whoever kept the old list.
;;;; Held back, both look like silence: TRUST-LIST's callers can say how old a list is.
;;;;
;;;; Nothing here goes to the network, keeps anything, or names a key, a relay or a server.

(in-package #:cl-nostr.release)

(defconstant +kind-release+ 30078)
(defconstant +kind-list+ 30000)
(defvar *releasers* "modus/releasers" "The \"d\" of an owner's list of releasers.")

(defun %hex64-p (s)
  (and (stringp s) (= (length s) 64)
       (every (lambda (c) (or (char<= #\0 c #\9) (char<= #\a c #\f))) s)))

(defun %number (s)
  (and (stringp s) (< 0 (length s) 12) (every (lambda (c) (char<= #\0 c #\9)) s) (parse-integer s)))

;;; ---- one release ----------------------------------------------------------

(defun release-tags (name build sha256 size servers)
  "The tags of a release: BUILD, an integer greater than the last one's, of NAME."
  (assert (and (integerp build) (< 0 build 100000000000) (%hex64-p sha256) (integerp size) (plusp size) servers))
  `(("d" ,name) ("build" ,(format nil "~d" build)) ("x" ,sha256) ("size" ,(format nil "~d" size))
    ,@(mapcar (lambda (s) (list "server" (string-right-trim "/" s))) servers)))

(defun releasers-tags (keys &key (d *releasers*))
  "The tags of an owner's list of releasers: KEYS, in hex."
  (assert (every #'%hex64-p keys))
  (cons (list "d" d) (mapcar (lambda (k) (list "p" k)) keys)))

(defun read-release (event name &key (above 0) keys)
  "EVENT as a release of NAME by one of KEYS, a plist (:BUILD :SHA256 :SIZE :SERVERS :TEXT :BY :AT), or
NIL and why not.  Its signature is checked last: it costs a slow machine seconds."
  (flet ((tag (n) (ev:first-tag-value event n)))
    (let ((build (%number (tag "build"))) (size (%number (tag "size"))) (sha (tag "x"))
          (servers (remove-if-not (lambda (s) (and (stringp s) (< 0 (length s) 300))) (ev:tag-values event "server"))))
      (cond ((not (and (eql (ev:event-kind event) +kind-release+) (equal (tag "d") name)))
             (values nil "not for this machine"))
            ((not (member (ev:event-pubkey event) keys :test #'equal)) (values nil "not by a key trusted here"))
            ((not (and build size (plusp size) (%hex64-p sha) servers)) (values nil "a part is missing"))
            ((<= build above) (values nil "not newer"))
            ((not (ev:valid-event-p event)) (values nil "its signature is wrong"))
            (t (list :build build :sha256 sha :size size :servers servers
                     :text (let ((c (ev:event-content event))) (subseq c 0 (min (length c) 500)))
                     :by (list (ev:event-pubkey event)) :at (ev:event-created-at event)))))))

;;; ---- whose ----------------------------------------------------------------

(defstruct (trust (:constructor %make-trust))
  "OWNERS and ROOT in hex; SIGNERS, how many keys must agree; LISTS, the newest list seen of each owner
that has one: ((OWNER . EVENT) ...), to be kept and given back to MAKE-TRUST."
  (owners '() :type list) (root nil) (signers 1 :type integer) (lists '() :type list))

(defun trust-list (trust event)
  "Take EVENT as an owner's list of releasers.  T where it is newer than the one here; else NIL and why."
  (let* ((by (ev:event-pubkey event)) (cell (assoc by (trust-lists trust) :test #'equal)) (old (cdr cell)))
    (cond ((not (and (eql (ev:event-kind event) +kind-list+) (equal (ev:first-tag-value event "d") *releasers*)))
           (values nil "not a list of releasers"))
          ((not (member by (trust-owners trust) :test #'equal)) (values nil "not an owner's"))
          ;; NIP-01: of two as old as each other, the one with the lower id
          ((and old (or (< (ev:event-created-at event) (ev:event-created-at old))
                        (and (= (ev:event-created-at event) (ev:event-created-at old))
                             (not (string< (or (ev:event-id event) "~") (ev:event-id old))))))
           (values nil "not newer"))
          ((not (ev:valid-event-p event)) (values nil "its signature is wrong"))
          (t (if cell (setf (cdr cell) event) (push (cons by event) (trust-lists trust)))
             t))))

(defun make-trust (&key owners root (signers 1) lists)
  "LISTS: events kept from before, in any order, each checked again (the disk they were on may have been
in another machine)."
  (let* ((owners (remove-duplicates (mapcar #'string-downcase owners) :test #'equal))
         (root (and root (string-downcase root)))
         (trust (%make-trust :owners owners :root root :signers signers)))
    (assert (and (every #'%hex64-p owners) (or (null root) (%hex64-p root)) (integerp signers) (plusp signers)) ()
            "owners and the root key are 64 hex digits, and signers at least 1")
    (dolist (e lists trust) (trust-list trust e))))

(defun trust-why (trust key)
  "Why KEY's releases are taken: :OWNER, (:LISTED OWNER ...), :ROOT; or NIL."
  (cond ((member key (trust-owners trust) :test #'equal) :owner)
        ((loop for (owner . e) in (trust-lists trust)
               when (member key (ev:p-tags e) :test #'equal) collect owner into by
               finally (return (and by (cons :listed by)))))
        ((and (trust-root trust) (equal key (trust-root trust))) :root)))

(defun trust-keys (trust)
  "Every key whose releases count here."
  (remove-duplicates
   (append (trust-owners trust)
           (loop for (nil . e) in (trust-lists trust) append (remove-if-not #'%hex64-p (ev:p-tags e)))
           (and (trust-root trust) (list (trust-root trust))))
   :test #'equal :from-end t))

;;; ---- what the relays are asked --------------------------------------------

(defun release-filters (trust name)
  "(values LISTS RELEASES), each a list of filters: ask for the owners' lists first, give the answers to
TRUST-LIST, and call this again for the releases: a list changes whose they are.  Either is NIL where there
is nobody to ask about."
  (values (and (trust-owners trust)
               (list (f:make-filter :kinds (list +kind-list+) :authors (trust-owners trust)
                                    :tags (list (cons "d" (list *releasers*))))))
          (and (trust-keys trust)
               (list (f:make-filter :kinds (list +kind-release+) :authors (trust-keys trust)
                                    :tags (list (cons "d" (list name))))))))

(defun choose-release (trust name events &key (above 0))
  "The release of NAME to take of EVENTS, whatever relays gave: the greatest build above ABOVE that
enough keys agree on, as READ-RELEASE gives it with every signer in :BY and every server they name; or NIL
and, for the screen, why the greatest one offered was not taken (NIL where there was none).
Two different releases that are both enough and both build N are neither taken: which is meant cannot be
known here."
  (let ((keys (trust-keys trust)) (found '()) (why nil))
    (dolist (e events)
      (multiple-value-bind (r no) (read-release e name :above above :keys keys)
        (if r
            (let ((same (find-if (lambda (x) (and (eql (getf x :build) (getf r :build)) (eql (getf x :size) (getf r :size))
                                                  (string= (getf x :sha256) (getf r :sha256))))
                                 found)))
              (if same
                  (setq found
                        (cons (list* :by (union (getf same :by) (getf r :by) :test #'equal)
                                     :servers (remove-duplicates (append (getf same :servers) (getf r :servers))
                                                                 :test #'equal :from-end t)
                                     (loop for (k v) on same by #'cddr
                                           unless (member k '(:by :servers)) collect k and collect v))
                              (remove same found)))
                  (push r found)))
            (when (equal no "its signature is wrong") (setq why no)))))
    (setq found (sort found #'> :key (lambda (r) (getf r :build))))
    (loop
      (let* ((r (first found)) (n (getf r :build))
             (these (remove-if-not (lambda (x) (eql (getf x :build) n)) found))
             (enough (remove-if (lambda (x) (< (length (getf x :by)) (trust-signers trust))) these)))
        (cond ((null found) (return (values nil why)))
              ((and enough (null (rest enough))) (return (first enough)))
              (enough (return (values nil (format nil "there are two different builds ~d" n))))
              (t (unless why (setq why (format nil "build ~d has ~d of the ~d signers asked for"
                                               n (reduce #'max these :key (lambda (x) (length (getf x :by))))
                                               (trust-signers trust))))
                 (setq found (set-difference found these))
                 (setq found (sort found #'> :key (lambda (r) (getf r :build))))))))))
