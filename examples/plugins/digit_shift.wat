;; Example CloakDB plugin: keyed digit shift.
;;
;; Every ASCII digit d at position i becomes (d + key[i mod 32]) mod 10;
;; everything else is kept, so `PO-2026-0042` stays `PO-dddd-dddd`. It is not
;; a bijection (use the built-in `scramble` for keys); it shows the contract:
;; no imports, a bump allocator reset before every value, and
;; cloak_transform(ptr, len) over [32-byte key][value] returning
;; (out_ptr << 32) | out_len.
;;
;; Install: cloak plugin add --data-dir cloak-data examples/plugins/digit_shift.wat
(module
  (memory (export "memory") 2)
  (global $heap (mut i32) (i32.const 1024))

  (func (export "cloak_reset")
    (global.set $heap (i32.const 1024)))

  (func (export "cloak_alloc") (param $len i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $len)))
    (if (i32.gt_u (global.get $heap) (i32.mul (memory.size) (i32.const 65536)))
      (then
        (drop (memory.grow
          (i32.add
            (i32.div_u
              (i32.sub (global.get $heap) (i32.mul (memory.size) (i32.const 65536)))
              (i32.const 65536))
            (i32.const 1))))))
    (local.get $p))

  (func (export "cloak_transform") (param $ptr i32) (param $len i32) (result i64)
    (local $i i32) (local $n i32) (local $v i32) (local $b i32) (local $k i32)
    (local.set $v (i32.add (local.get $ptr) (i32.const 32)))
    (local.set $n (i32.sub (local.get $len) (i32.const 32)))
    (block $done
      (loop $next
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $b (i32.load8_u (i32.add (local.get $v) (local.get $i))))
        (if (i32.and (i32.ge_u (local.get $b) (i32.const 48)) (i32.le_u (local.get $b) (i32.const 57)))
          (then
            (local.set $k (i32.load8_u (i32.add (local.get $ptr) (i32.rem_u (local.get $i) (i32.const 32)))))
            (i32.store8 (i32.add (local.get $v) (local.get $i))
              (i32.add (i32.const 48)
                (i32.rem_u (i32.add (i32.sub (local.get $b) (i32.const 48)) (local.get $k)) (i32.const 10))))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $next)))
    (i64.or
      (i64.shl (i64.extend_i32_u (local.get $v)) (i64.const 32))
      (i64.extend_i32_u (local.get $n)))))
