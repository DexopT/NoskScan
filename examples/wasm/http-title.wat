;; http-title -- a detector example for NoskScan.
;;
;; Detectors run after version detection. This one scans the raw captured
;; response bytes (available through `nosk_banner`, so no JSON byte-array
;; parsing is needed) for the first `<title>...</title>` pair and emits it as an
;; informational finding.
;;
;; ABI used:
;;   nosk_input(ptr) -> i32          copy the JSON DetectorInput into memory
;;   nosk_banner_len() -> i32        length of the captured response
;;   nosk_banner(ptr) -> i32         copy the captured response into memory
;;   nosk_emit(ptr, len) -> i32      publish the DetectorOutput JSON document
;;   nosk_log(level, ptr, len)       host log line
;;
;; Output: {"findings":[{"kind":"info","name":"http-title","output":"<title>",...}]}
;; When no title is present the module emits {"findings":[]} instead.
(module
  (import "nosk" "nosk_input" (func $input (param i32) (result i32)))
  (import "nosk" "nosk_banner_len" (func $banner_len (result i32)))
  (import "nosk" "nosk_banner" (func $banner (param i32) (result i32)))
  (import "nosk" "nosk_emit" (func $emit (param i32 i32) (result i32)))
  (import "nosk" "nosk_log" (func $log (param i32 i32 i32)))

  (memory (export "memory") 2)

  ;; Memory map:
  ;;   0..8192      input document
  ;;   8192..       output prefix (58 bytes)
  ;;   120000..     output suffix (31 bytes, copied after the title)
  ;;   12288..      "<title>" needle
  ;;   12416..      empty findings document
  ;;   12672..      log message
  ;;   16384..      captured banner (bounded by the 2-page memory)
  (data (i32.const 8192)
    "{\"findings\":[{\"kind\":\"info\",\"name\":\"http-title\",\"output\":\"")
  (data (i32.const 120000) "\",\"cve\":null,\"severity\":null}]}")
  (data (i32.const 12288) "<title>")
  (data (i32.const 12416) "{\"findings\":[]}")
  (data (i32.const 12672) "banner has no title")

  ;; Return the index of `needle` in `ptr[0..len]`, or -1.
  (func $find
    (param $ptr i32) (param $len i32) (param $needle i32) (param $needle_len i32)
    (result i32)
    (local $i i32)
    (local $j i32)
    (block $not_found
      (loop $outer
        (br_if $not_found
          (i32.gt_u (i32.add (local.get $i) (local.get $needle_len)) (local.get $len)))
        (local.set $j (i32.const 0))
        (block $mismatch
          (loop $inner
            (br_if $mismatch (i32.ge_u (local.get $j) (local.get $needle_len)))
            (br_if $mismatch
              (i32.ne
                (i32.load8_u
                  (i32.add (i32.add (local.get $ptr) (local.get $i)) (local.get $j)))
                (i32.load8_u (i32.add (local.get $needle) (local.get $j)))))
            (local.set $j (i32.add (local.get $j) (i32.const 1)))
            (br $inner)))
        (if (i32.eq (local.get $j) (local.get $needle_len))
          (then (return (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $outer)))
    (i32.const -1))

  (func (export "detect") (result i32)
    (local $banner_size i32)
    (local $index i32)
    (local $start i32)
    (local $end i32)
    (local $title_len i32)
    (drop (call $input (i32.const 0)))
    (local.set $banner_size (call $banner (i32.const 16384)))
    (local.set $index
      (call $find (i32.const 16384) (local.get $banner_size) (i32.const 12288)
        (i32.const 7)))
    (if (i32.lt_s (local.get $index) (i32.const 0))
      (then
        (call $log (i32.const 2) (i32.const 12672) (i32.const 19))
        (drop (call $emit (i32.const 12416) (i32.const 15)))
        (return (i32.const 0))))
    ;; The title starts after "<title>" and runs up to the next '<'.
    (local.set $start
      (i32.add (i32.add (i32.const 16384) (local.get $index)) (i32.const 7)))
    (local.set $end (local.get $start))
    (block $done
      (loop $scan
        (br_if $done
          (i32.ge_u (local.get $end)
            (i32.add (i32.const 16384) (local.get $banner_size))))
        (br_if $done (i32.eq (i32.load8_u (local.get $end)) (i32.const 60)))
        (local.set $end (i32.add (local.get $end) (i32.const 1)))
        (br $scan)))
    (local.set $title_len (i32.sub (local.get $end) (local.get $start)))
    ;; The output buffer is prefix || title || suffix, so copy the title and
    ;; then the suffix directly after it. memory.copy has memmove semantics, so
    ;; large titles may safely overlap the banner region.
    (memory.copy
      (i32.add (i32.const 8192) (i32.const 58))
      (local.get $start)
      (local.get $title_len))
    (memory.copy
      (i32.add (i32.add (i32.const 8192) (i32.const 58)) (local.get $title_len))
      (i32.const 120000)
      (i32.const 31))
    (drop
      (call $emit (i32.const 8192)
        (i32.add (i32.const 58)
          (i32.add (local.get $title_len) (i32.const 31)))))
    (i32.const 0))
)
