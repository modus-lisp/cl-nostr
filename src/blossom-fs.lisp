;;;; blossom-fs.lisp -- a Blossom server as a read-only filesystem, for modus's CAB-MOUNT.
;;;;
;;;; The same file protocol as cl-smb's SMB-FILESYSTEM (see its mount.lisp): a function of
;;;; (OP &REST ARGS) that a host mounts at a directory, say /Volumes/Blobs.  The root lists the
;;;; blobs the server holds for PUBKEYS (BUD-02 /list), each named <sha256>.<ext>, the
;;;; extension from the blob's type.  Any /<sha256>[.ext] reads, listed or not, and only when
;;;; the bytes hash to that name: the server is not trusted for content, only for keeping it.
;;;; Writes refuse.  A listing answers for a few seconds; the last blob read is kept.
;;;;
;;;; Its own small system (cl-nostr/blossom-fs: cl-nostr/core and seal/http), so a desk can
;;;; mount Blossom without the relay client, threads pool and WebSocket of cl-nostr itself.

(defpackage #:cl-nostr.blossom-fs
  (:use #:cl)
  (:local-nicknames (#:u #:cl-nostr.util) (#:json #:json-simple))
  (:export #:blossom-filesystem #:*blossom-fs-fresh-seconds* #:*blossom-fs-types*))

(in-package #:cl-nostr.blossom-fs)

(defvar *blossom-fs-fresh-seconds* 5 "How long a listing answers for the server.")

(defparameter *blossom-fs-types*
  '(("application/x-modus-pea" . "pea") ("application/pdf" . "pdf") ("text/plain" . "txt")
    ("text/html" . "html") ("image/png" . "png") ("image/jpeg" . "jpg") ("image/webp" . "webp")
    ("video/webm" . "webm") ("audio/ogg" . "ogg") ("application/json" . "json"))
  "Blob type -> file extension; any other type is \"bin\".")

(defun %bfs-ext (type)
  (or (cdr (assoc (subseq type 0 (or (position #\; type) (length type))) *blossom-fs-types*
                  :test #'string-equal))
      "bin"))

(defun %bfs-sha (path)
  "The sha256 named by \"/<sha>[.ext]\", or NIL."
  (let* ((leaf (string-left-trim "/" path))
         (end (or (position #\. leaf) (length leaf))))
    (when (and (= end 64) (every (lambda (c) (digit-char-p c 16)) (subseq leaf 0 64)))
      (string-downcase (subseq leaf 0 64)))))

(defun %bfs-get (url &optional expect)
  "URL's body as octets; signals unless 200 and, given EXPECT, unless it hashes to EXPECT."
  (let* ((r (seal.http:http-get url))
         (body (coerce (seal.http:response-body r) '(vector (unsigned-byte 8)))))
    (unless (eql 200 (seal.http:response-status r))
      (error "~a: HTTP ~a" url (seal.http:response-status r)))
    (when (and expect (not (string-equal expect (u:bytes->hex (u:sha256 body)))))
      (error "~a: the body is not the blob ~a" url expect))
    body))

(defun blossom-filesystem (server &key pubkeys)
  "A function speaking modus's file protocol over the Blossom SERVER (a base URL), listing
   the blobs of PUBKEYS (hex) at its root.  A second value forgets what it has cached."
  (let ((lock (sb-thread:make-mutex :name "blossom-fs")) (listed nil) (listed-at nil) (last-sha nil) (last-bytes nil))
    (labels ((fresh-p () (and listed-at (< (- (get-internal-real-time) listed-at)
                                         (* *blossom-fs-fresh-seconds* internal-time-units-per-second))))
             (listing ()
               ;; name -> (sha size uploaded)
               (unless (fresh-p)
                 (let ((names (make-hash-table :test 'equal)))
                   (dolist (pk pubkeys)
                     (let ((all (json:parse (u:utf8->string
                                             (%bfs-get (format nil "~a/list/~a" (string-right-trim "/" server) pk))))))
                       (progn
                         (map nil (lambda (d)
                                    (let ((sha (gethash "sha256" d)))
                                      (when (and (stringp sha) (%bfs-sha sha))
                                        (setf (gethash (format nil "~a.~a" (string-downcase sha)
                                                               (%bfs-ext (or (gethash "type" d) "")))
                                                       names)
                                              (list (string-downcase sha) (or (gethash "size" d) 0)
                                                    (or (gethash "uploaded" d) 0))))))
                              all))))
                   (setf listed names listed-at (get-internal-real-time))))
               listed)
             (root-p (path) (member (string-trim "/" path) '("") :test #'string=))
             (entry (path) (gethash (string-left-trim "/" path) (listing)))
             (blob (path)
               (let ((sha (%bfs-sha path)))
                 (cond ((null sha) (error "~a: no such blob" path))
                       ((equal sha last-sha) last-bytes)
                       (t (let ((b (%bfs-get (format nil "~a/~a" (string-right-trim "/" server) sha) sha)))
                            (setf last-sha sha last-bytes b))))))
             (op (op path args)
               (declare (ignore args))
               (ecase op
                 (:exists (or (root-p path) (and (entry path) t)
                              (and (%bfs-sha path) (ignore-errors (blob path)) t)))
                 (:dir-p (and (root-p path) t))
                 (:size (cond ((root-p path) -1)
                              ((entry path) (second (entry path)))
                              ((ignore-errors (blob path)) (length (blob path)))
                              (t -1)))
                 (:mtime (let ((e (and (not (root-p path)) (entry path)))) (if e (third e) 0)))
                 (:read (blob path))
                 (:readdir (unless (root-p path) (error "~a is not a folder" path))
                  (let ((names '()))
                    (maphash (lambda (k v) (declare (ignore v)) (push k names)) (listing))
                    (sort names #'string<)))
                 ((:create :write-byte :write-bytes :mkdir) (error "~a is read-only" server))
                 ((:unlink :rename) -1))))
      (values (lambda (o &rest args)
                (sb-thread:with-recursive-lock (lock)
                  (op o (if (stringp (first args)) (first args) "/") (rest args))))
              (lambda ()
                (sb-thread:with-recursive-lock (lock) (setf listed nil listed-at nil last-sha nil last-bytes nil))
                nil)))))
