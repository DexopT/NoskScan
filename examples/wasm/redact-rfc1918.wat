;; redact-rfc1918 -- a transformer example for NoskScan.
;;
;; Transformers run after merge and before the output sinks. This one detects
;; RFC1918 private host addresses and redacts the host address and hostname so
;; a report can be shared without leaking internal topology.
;;
;; The TransformInput document always starts with `{"addr":"<ip>",...}`, so the
;; address string begins at byte offset 9. That lets a hand-written module
;; inspect it without a JSON parser.
;;
;; ABI used:
;;   nosk_input(ptr) -> i32       copy the JSON TransformInput into memory
;;   nosk_emit(ptr, len) -> i32   publish the TransformOutput JSON document
;;   nosk_log(level, ptr, len)    host log line
;;
;; Output: {"fields":{"addr":"0.0.0.0","hostname":"redacted"}} for private hosts,
;;         {"fields":{}} for public hosts.
(module
  (import "nosk" "nosk_input" (func $input (param i32) (result i32)))
  (import "nosk" "nosk_emit" (func $emit (param i32 i32) (result i32)))
  (import "nosk" "nosk_log" (func $log (param i32 i32 i32)))

  (memory (export "memory") 1)

  ;; Memory map:
  ;;   0..4096      input document
  ;;   4096..       no-op patch
  ;;   8192..       redaction patch
  ;;   12288..      log message
  ;;   12352..      private-address prefixes
  (data (i32.const 4096) "{\"fields\":{}}")
  (data (i32.const 8192) "{\"fields\":{\"addr\":\"0.0.0.0\",\"hostname\":\"redacted\"}}")
  (data (i32.const 12288) "rfc1918 host redacted")
  (data (i32.const 12352) "10.")
  (data (i32.const 12384) "172.")
  (data (i32.const 12416) "192.168.")

  ;; Return 1 when `ptr[0..len]` equals `pattern[0..len]`.
  (func $starts_with (param $ptr i32) (param $pattern i32) (param $len i32) (result i32)
    (local $i i32)
    (block $mismatch
      (loop $compare
        (br_if $mismatch (i32.ge_u (local.get $i) (local.get $len)))
        (br_if $mismatch
          (i32.ne
            (i32.load8_u (i32.add (local.get $ptr) (local.get $i)))
            (i32.load8_u (i32.add (local.get $pattern) (local.get $i)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $compare)))
    (i32.eq (local.get $i) (local.get $len)))

  (func $redact
    (call $log (i32.const 2) (i32.const 12288) (i32.const 21))
    (drop (call $emit (i32.const 8192) (i32.const 51))))

  (func (export "transform") (result i32)
    (local $len i32)
    (local.set $len (call $input (i32.const 0)))
    (if (i32.lt_u (local.get $len) (i32.const 17))
      (then
        (drop (call $emit (i32.const 4096) (i32.const 13)))
        (return (i32.const 0))))
    (if (call $starts_with (i32.const 9) (i32.const 12352) (i32.const 3))
      (then (call $redact))
      (else
        (if (call $starts_with (i32.const 9) (i32.const 12384) (i32.const 4))
          (then (call $redact))
          (else
            (if (call $starts_with (i32.const 9) (i32.const 12416) (i32.const 8))
              (then (call $redact))
              (else (drop (call $emit (i32.const 4096) (i32.const 13)))))))))
    (i32.const 0))
)
