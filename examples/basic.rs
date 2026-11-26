//! Demonstrates the multi-hook registry:
//!
//!     cargo run --example basic

use smilehook::global;
use std::sync::atomic::{AtomicPtr, Ordering};

static ADD_ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static MUL_ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

#[inline(never)]
extern "C" fn add(a: i32, b: i32) -> i32 {
    std::hint::black_box(a) + std::hint::black_box(b)
}

#[inline(never)]
extern "C" fn mul(a: i32, b: i32) -> i32 {
    std::hint::black_box(a) * std::hint::black_box(b)
}

extern "C" fn add_detour(a: i32, b: i32) -> i32 {
    let original: extern "C" fn(i32, i32) -> i32 =
        unsafe { std::mem::transmute(ADD_ORIGINAL.load(Ordering::SeqCst)) };
    original(a, b) + 1000
}

extern "C" fn mul_detour(a: i32, b: i32) -> i32 {
    let original: extern "C" fn(i32, i32) -> i32 =
        unsafe { std::mem::transmute(MUL_ORIGINAL.load(Ordering::SeqCst)) };
    original(a, b) * 10
}

fn main() -> smilehook::Result<()> {
    let registry = global();
    let add_target = add as *const () as *mut u8;
    let mul_target = mul as *const () as *mut u8;

    // Call the targets through black_box so the optimizer cannot fold them.
    let add_fn: extern "C" fn(i32, i32) -> i32 = std::hint::black_box(add);
    let mul_fn: extern "C" fn(i32, i32) -> i32 = std::hint::black_box(mul);

    // SAFETY: each detour is ABI-compatible with its target.
    unsafe {
        let add_trampoline = registry.create(add_target, add_detour as *const () as *const u8)?;
        let mul_trampoline = registry.create(mul_target, mul_detour as *const () as *const u8)?;
        ADD_ORIGINAL.store(add_trampoline as *mut u8, Ordering::SeqCst);
        MUL_ORIGINAL.store(mul_trampoline as *mut u8, Ordering::SeqCst);
    }
    println!("registered {} hooks", registry.len());

    println!(
        "before:   add(2, 3) = {}, mul(2, 3) = {}",
        add_fn(2, 3),
        mul_fn(2, 3)
    );

    // SAFETY: single-threaded; no other thread executes the targets.
    unsafe { registry.enable_all()? };
    println!(
        "enabled:  add(2, 3) = {}, mul(2, 3) = {}",
        add_fn(2, 3),
        mul_fn(2, 3)
    );

    unsafe { registry.disable_all()? };
    println!(
        "disabled: add(2, 3) = {}, mul(2, 3) = {}",
        add_fn(2, 3),
        mul_fn(2, 3)
    );

    unsafe {
        registry.remove(add_target)?;
        registry.remove(mul_target)?;
    }
    println!("remaining hooks: {}", registry.len());

    Ok(())
}
