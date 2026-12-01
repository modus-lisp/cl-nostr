;;;; inspect/cli-test.lisp — the cl-nostr command's argument handling, in the image.
;;;;
;;;; Calls CL-NOSTR.CLI:MAIN the way bin/cl-nostr does, minus the process: no relay is
;;;; contacted, because every case here returns before connecting.

(defpackage #:cl-nostr.cli-test (:use #:cl) (:export #:run))
(in-package #:cl-nostr.cli-test)

(defun call (&rest args)
  "MAIN on ARGS => (values exit-code stdout stderr)."
  (let* ((err (make-string-output-stream))
         (code nil)
         (out (with-output-to-string (*standard-output*)
                (let ((*error-output* err)) (setf code (cl-nostr.cli:main args))))))
    (values code out (get-output-stream-string err))))

(defun run ()
  (let ((fails 0))
    (flet ((check (name ok) (format t "  ~:[FAIL~;ok  ~]  ~a~%" ok name) (unless ok (incf fails))))
      (format t "~&=== cl-nostr command ===~%")
      (dolist (flag '("--help" "-h"))
        (multiple-value-bind (code out) (call flag)
          (check (format nil "~a: usage on stdout, exit 0" flag)
                 (and (eql code 0) (search "usage: cl-nostr" out)))))
      (multiple-value-bind (code out err) (call "npub1notasecret")
        (check "a non-nsec argument: usage on stderr, exit 2"
               (and (eql code 2) (string= out "") (search "usage: cl-nostr" err))))
      (multiple-value-bind (code) (call "nsec1a" "nsec1b")
        (check "two keys: exit 2" (eql code 2))))
    (when (plusp fails) (error "cl-nostr command: ~d failures" fails))
    t))
