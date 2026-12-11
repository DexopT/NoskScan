;; syn-payload -- a probe-builder example for NoskScan.
;;
;; Probe builders run before a probe is sent. This one replaces the empty
;; payload of a TCP SYN probe with an HTTP/1.0 GET request so that services
;; which only answer after a request still produce a banner. The manifest
;; declares `priority = 150`, which is above the 100 threshold the planner uses
;; to decide whether a script may override built-in probes.
;;
;; ABI used:
;;   nosk_input_len() -> i32      length of the JSON ProbeContext
;;   nosk_input(ptr) -> i32       copy the context into memory
;;   nosk_emit(ptr, len) -> i32   publish the ProbePayload JSON document
;;
;; Output: {"bytes":[71,69,84,...],"flags":1}
;;   flags = 1 (PROBE_FLAG_REPLACE_DEFAULT)
(module
  (import "nosk" "nosk_input_len" (func $input_len (result i32)))
  (import "nosk" "nosk_input" (func $input (param i32) (result i32)))
  (import "nosk" "nosk_emit" (func $emit (param i32 i32) (result i32)))

  (memory (export "memory") 1)

  ;; The output document lives above the input buffer.
  (data (i32.const 4096)
    "{\"bytes\":[71,69,84,32,47,32,72,84,84,80,47,49,46,48,13,10,13,10],\"flags\":1}")

  (func (export "build") (result i32)
    (local $len i32)
    (local.set $len (call $input_len))
    ;; Keep the input copy from clobbering the constant output document.
    (if (i32.gt_u (local.get $len) (i32.const 4096))
      (then (return (i32.const -1))))
    (drop (call $input (i32.const 0)))
    (drop (call $emit (i32.const 4096) (i32.const 75)))
    (i32.const 0))
)
