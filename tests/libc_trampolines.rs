//! Compare callable trampolines with the live libc and an independent expected
//! result. Hooks stay disabled so libc calls made by the test harness are untouched.

use smilehook::{Hook, symbol_address};
use std::ffi::{c_char, c_int, c_long, c_void};

/// Using the symbol itself as the nominal detour gives it exactly the required
/// ABI. These tests call only the trampoline and never enable the entry jump.
fn prepare(symbol: &str) -> (*mut u8, Hook) {
    let entry = symbol_address(symbol).unwrap();
    let hook = unsafe { Hook::new(entry, entry) }.unwrap();
    (entry, hook)
}

const LENGTHS: &[usize] = &[
    0, 1, 2, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255,
];

#[test]
fn memchr_and_memrchr_preserve_null_and_exact_match_addresses() {
    type Search = unsafe extern "C" fn(*const c_void, c_int, usize) -> *mut c_void;
    let data: Vec<u8> = (0..320).map(|i| (i % 19) as u8).collect();
    for name in ["memchr", "memrchr"] {
        let (entry, hook) = prepare(name);
        // SAFETY: both symbols have the C signature above. The mapping stays
        // alive and every call is bounded by the length of its source slice.
        let original: Search = unsafe { std::mem::transmute(entry) };
        let relocated: Search = unsafe { std::mem::transmute(hook.trampoline()) };
        for start in 0..32 {
            for &len in LENGTHS {
                let bytes = &data[start..start + len];
                for needle in [0, 1, 9, 18, 255, 256, -1] {
                    let matches = |&b: &u8| b == needle as u8;
                    let index = if name == "memchr" {
                        bytes.iter().position(matches)
                    } else {
                        bytes.iter().rposition(matches)
                    };
                    let expected = index.map_or(std::ptr::null_mut(), |i| {
                        bytes.as_ptr().wrapping_add(i).cast_mut().cast()
                    });
                    for search in [original, relocated] {
                        let found = unsafe { search(bytes.as_ptr().cast(), needle, len) };
                        assert_eq!(
                            found, expected,
                            "{name}: start={start}, len={len}, needle={needle}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn memmove_preserves_overlaps_and_surrounding_bytes() {
    type Move = unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> *mut c_void;
    let (entry, hook) = prepare("memmove");
    let original: Move = unsafe { std::mem::transmute(entry) };
    let relocated: Move = unsafe { std::mem::transmute(hook.trampoline()) };
    let initial: [u8; 512] = std::array::from_fn(|i| (i % 251) as u8);
    for src in [64usize, 65, 79, 96] {
        for delta in [-64isize, -17, -1, 0, 1, 17, 64] {
            let dst = src.checked_add_signed(delta).unwrap();
            for &len in LENGTHS {
                let mut expected = initial;
                expected.copy_within(src..src + len, dst);
                for move_bytes in [original, relocated] {
                    let mut actual = initial;
                    let base = actual.as_mut_ptr();
                    let dest = base.wrapping_add(dst).cast();
                    // SAFETY: both ranges fit in actual and memmove allows overlap.
                    let result = unsafe { move_bytes(dest, base.wrapping_add(src).cast(), len) };
                    assert_eq!(result, dest, "memmove must return its destination");
                    assert_eq!(actual, expected, "src={src}, dst={dst}, len={len}");
                }
            }
        }
    }
}

#[test]
fn strtol_preserves_value_end_pointer_and_errno() {
    type Parse = unsafe extern "C" fn(*const c_char, *mut *mut c_char, c_int) -> c_long;
    let (entry, hook) = prepare("strtol");
    let original: Parse = unsafe { std::mem::transmute(entry) };
    let relocated: Parse = unsafe { std::mem::transmute(hook.trampoline()) };
    // Linux x86-64 has 64-bit longs. Offsets include any whitespace, sign and prefix.
    for (input, base, value, consumed, error) in [
        (c"", 10, 0, 0, 0),
        (c"xyz", 10, 0, 0, 0),
        (c"  -42!", 10, -42, 5, 0),
        (c"0xffg", 0, 255, 4, 0),
        (c"077tail", 0, 63, 3, 0),
        (c"9223372036854775807", 10, c_long::MAX, 19, 0),
        (c"-9223372036854775808", 10, c_long::MIN, 20, 0),
        (c"9223372036854775808!", 10, c_long::MAX, 19, libc::ERANGE),
        (c"-9223372036854775809!", 10, c_long::MIN, 20, libc::ERANGE),
    ] {
        for parse in [original, relocated] {
            let mut end = std::ptr::null_mut();
            // SAFETY: errno belongs to this thread, input is terminated, and
            // end is a writable output pointer. Capture errno before asserting.
            let (actual, errno) = unsafe {
                let slot = libc::__errno_location();
                let previous = *slot;
                *slot = 0;
                let actual = parse(input.as_ptr(), &mut end, base);
                let errno = *slot;
                *slot = previous;
                (actual, errno)
            };
            assert_eq!(
                (actual, end, errno),
                (
                    value,
                    input.as_ptr().wrapping_add(consumed).cast_mut(),
                    error
                ),
                "{input:?}"
            );
        }
    }
}
