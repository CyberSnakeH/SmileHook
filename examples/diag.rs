//! Diagnostic tool: disassembles a target prologue and the generated
//! trampoline side by side.
//!
//!     cargo run --example diag

use iced_x86::{Decoder, DecoderOptions, Formatter, NasmFormatter};
use smilehook::Hook;
use std::sync::atomic::{AtomicPtr, Ordering};

static ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

#[inline(never)]
extern "C" fn target(x: i32) -> i32 {
    let a = std::hint::black_box(x);
    let b = std::hint::black_box(a.wrapping_mul(2));
    std::hint::black_box(a + b + 1)
}

extern "C" fn detour(x: i32) -> i32 {
    let original: extern "C" fn(i32) -> i32 =
        unsafe { std::mem::transmute(ORIGINAL.load(Ordering::SeqCst)) };
    original(x) * 100
}

fn disassemble(label: &str, bytes: &[u8], ip: u64) {
    println!("--- {label} @ {ip:#x} ---");
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    let mut formatter = NasmFormatter::new();
    let mut text = String::new();
    while decoder.can_decode() {
        let instruction = decoder.decode();
        text.clear();
        formatter.format(&instruction, &mut text);
        let offset = (instruction.ip() - ip) as usize;
        let raw = &bytes[offset..offset + instruction.len()];
        let hex: String = raw.iter().map(|b| format!("{b:02x} ")).collect();
        println!("  {:#018x}: {:<26} {}", instruction.ip(), hex, text);
        if instruction.is_invalid() {
            break;
        }
    }
}

fn main() {
    let target_ptr = target as *const () as *mut u8;
    println!("target @ {target_ptr:p}");

    // SAFETY: `target` is a readable function in this process.
    let prologue = unsafe { std::slice::from_raw_parts(target_ptr as *const u8, 32) };
    disassemble("TARGET (first 32 bytes)", prologue, target_ptr as u64);

    // SAFETY: `detour` is ABI-compatible with `target`.
    let mut hook = unsafe { Hook::new(target_ptr, detour as *const () as *const u8).unwrap() };
    ORIGINAL.store(hook.trampoline() as *mut u8, Ordering::SeqCst);

    let trampoline = hook.trampoline();
    println!(
        "\ntrampoline @ {trampoline:p} (|delta| vs target = {:#x})",
        (trampoline as i64 - target_ptr as i64).unsigned_abs()
    );
    // SAFETY: the trampoline mapping is at least 48 bytes long.
    let trampoline_bytes = unsafe { std::slice::from_raw_parts(trampoline, 48) };
    disassemble(
        "TRAMPOLINE (first 48 bytes)",
        trampoline_bytes,
        trampoline as u64,
    );

    let f: extern "C" fn(i32) -> i32 = std::hint::black_box(target);
    println!("\nbefore enable: f(5) = {}", f(5));
    // SAFETY: single-threaded.
    unsafe { hook.enable().unwrap() };
    println!("after enable:  f(5) = {}", f(5));
}
