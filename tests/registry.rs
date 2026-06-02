//! Tests for the multi-hook [`Registry`]. Each test uses a fresh, local
//! registry and its own target function, so the tests stay independent under
//! parallel execution (hooking patches process-global code, so distinct
//! targets are what keep them from interfering).

use smilehook::{Error, Registry};
use std::sync::atomic::{AtomicPtr, Ordering};

// --- Scenario 1: create / enable / trampoline / disable / remove ----------

static ORIG_A: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

#[inline(never)]
extern "C" fn target_a(x: i32) -> i32 {
    std::hint::black_box(x) + std::hint::black_box(10)
}

extern "C" fn detour_a(x: i32) -> i32 {
    let original: extern "C" fn(i32) -> i32 =
        unsafe { std::mem::transmute(ORIG_A.load(Ordering::SeqCst)) };
    original(x) * 2
}

#[test]
fn create_enable_disable_remove_round_trip() {
    let registry = Registry::new();
    let target = target_a as *const () as *mut u8;
    let f: extern "C" fn(i32) -> i32 = std::hint::black_box(target_a);

    assert_eq!(std::hint::black_box(f(5)), 15);

    let trampoline = unsafe { registry.create(target, detour_a as *const () as *const u8).unwrap() };
    ORIG_A.store(trampoline as *mut u8, Ordering::SeqCst);
    assert!(registry.is_installed(target));
    assert_eq!(registry.len(), 1);

    unsafe { registry.enable(target).unwrap() };
    assert_eq!(std::hint::black_box(f(5)), 30); // (5 + 10) * 2

    unsafe { registry.disable(target).unwrap() };
    assert_eq!(std::hint::black_box(f(5)), 15);

    unsafe { registry.remove(target).unwrap() };
    assert!(!registry.is_installed(target));
    assert!(registry.is_empty());
    assert_eq!(std::hint::black_box(f(5)), 15);
}

// --- Scenario 2: duplicate creation is rejected ---------------------------

#[inline(never)]
extern "C" fn target_dup(x: i32) -> i32 {
    std::hint::black_box(x).wrapping_add(1)
}

extern "C" fn detour_dup(x: i32) -> i32 {
    std::hint::black_box(x)
}

#[test]
fn duplicate_create_is_rejected() {
    let registry = Registry::new();
    let target = target_dup as *const () as *mut u8;
    let detour = detour_dup as *const () as *const u8;

    unsafe { registry.create(target, detour).unwrap() };
    let second = unsafe { registry.create(target, detour) };
    assert_eq!(second.unwrap_err(), Error::AlreadyHooked);
    assert_eq!(registry.len(), 1);
}

// --- Scenario 3: operations on an unknown target report NotFound ----------

#[inline(never)]
extern "C" fn target_unknown(x: i32) -> i32 {
    std::hint::black_box(x)
}

#[test]
fn operations_on_unknown_target_report_not_found() {
    let registry = Registry::new();
    let target = target_unknown as *const () as *mut u8;

    assert_eq!(unsafe { registry.enable(target) }.unwrap_err(), Error::NotFound);
    assert_eq!(unsafe { registry.disable(target) }.unwrap_err(), Error::NotFound);
    assert_eq!(unsafe { registry.remove(target) }.unwrap_err(), Error::NotFound);
    assert!(!registry.is_installed(target));
}

// --- Scenario 4: bulk enable_all / disable_all ----------------------------

static ORIG_X: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static ORIG_Y: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

#[inline(never)]
extern "C" fn target_x(v: i32) -> i32 {
    std::hint::black_box(v) + std::hint::black_box(1)
}

#[inline(never)]
extern "C" fn target_y(v: i32) -> i32 {
    std::hint::black_box(v) + std::hint::black_box(2)
}

extern "C" fn detour_x(v: i32) -> i32 {
    let original: extern "C" fn(i32) -> i32 =
        unsafe { std::mem::transmute(ORIG_X.load(Ordering::SeqCst)) };
    original(v) + 1000
}

extern "C" fn detour_y(v: i32) -> i32 {
    let original: extern "C" fn(i32) -> i32 =
        unsafe { std::mem::transmute(ORIG_Y.load(Ordering::SeqCst)) };
    original(v) + 2000
}

#[test]
fn enable_all_and_disable_all() {
    let registry = Registry::new();
    let tx = target_x as *const () as *mut u8;
    let ty = target_y as *const () as *mut u8;
    let fx: extern "C" fn(i32) -> i32 = std::hint::black_box(target_x);
    let fy: extern "C" fn(i32) -> i32 = std::hint::black_box(target_y);

    let trampoline_x = unsafe { registry.create(tx, detour_x as *const () as *const u8).unwrap() };
    let trampoline_y = unsafe { registry.create(ty, detour_y as *const () as *const u8).unwrap() };
    ORIG_X.store(trampoline_x as *mut u8, Ordering::SeqCst);
    ORIG_Y.store(trampoline_y as *mut u8, Ordering::SeqCst);
    assert_eq!(registry.len(), 2);

    assert_eq!(std::hint::black_box(fx(0)), 1);
    assert_eq!(std::hint::black_box(fy(0)), 2);

    unsafe { registry.enable_all().unwrap() };
    assert_eq!(std::hint::black_box(fx(0)), 1001); // 1 + 1000
    assert_eq!(std::hint::black_box(fy(0)), 2002); // 2 + 2000

    unsafe { registry.disable_all().unwrap() };
    assert_eq!(std::hint::black_box(fx(0)), 1);
    assert_eq!(std::hint::black_box(fy(0)), 2);
}

// --- Scenario 5: queued batch apply ---------------------------------------

static ORIG_P: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static ORIG_Q: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

#[inline(never)]
extern "C" fn target_p(v: i32) -> i32 {
    std::hint::black_box(v) + std::hint::black_box(3)
}

#[inline(never)]
extern "C" fn target_q(v: i32) -> i32 {
    std::hint::black_box(v) + std::hint::black_box(4)
}

extern "C" fn detour_p(v: i32) -> i32 {
    let original: extern "C" fn(i32) -> i32 =
        unsafe { std::mem::transmute(ORIG_P.load(Ordering::SeqCst)) };
    original(v) + 100
}

extern "C" fn detour_q(v: i32) -> i32 {
    let original: extern "C" fn(i32) -> i32 =
        unsafe { std::mem::transmute(ORIG_Q.load(Ordering::SeqCst)) };
    original(v) + 200
}

#[test]
fn queue_and_apply_batch() {
    let registry = Registry::new();
    let tp = target_p as *const () as *mut u8;
    let tq = target_q as *const () as *mut u8;
    let fp: extern "C" fn(i32) -> i32 = std::hint::black_box(target_p);
    let fq: extern "C" fn(i32) -> i32 = std::hint::black_box(target_q);

    let trampoline_p = unsafe { registry.create(tp, detour_p as *const () as *const u8).unwrap() };
    let trampoline_q = unsafe { registry.create(tq, detour_q as *const () as *const u8).unwrap() };
    ORIG_P.store(trampoline_p as *mut u8, Ordering::SeqCst);
    ORIG_Q.store(trampoline_q as *mut u8, Ordering::SeqCst);

    // Queueing does not patch anything yet.
    registry.queue_enable(tp).unwrap();
    registry.queue_enable(tq).unwrap();
    assert_eq!(std::hint::black_box(fp(0)), 3);
    assert_eq!(std::hint::black_box(fq(0)), 4);

    // One freeze enables both.
    unsafe { registry.apply_queued().unwrap() };
    assert_eq!(std::hint::black_box(fp(0)), 103); // 3 + 100
    assert_eq!(std::hint::black_box(fq(0)), 204); // 4 + 200

    // A mixed batch: disable one, leave the other enabled.
    registry.queue_disable(tp).unwrap();
    unsafe { registry.apply_queued().unwrap() };
    assert_eq!(std::hint::black_box(fp(0)), 3);
    assert_eq!(std::hint::black_box(fq(0)), 204);

    // Queueing an unknown target reports NotFound.
    assert_eq!(
        registry.queue_enable(target_unknown as *const () as *mut u8).unwrap_err(),
        Error::NotFound,
    );

    // A no-op apply (nothing queued, or already in the requested state) is fine.
    unsafe { registry.apply_queued().unwrap() };
    registry.queue_enable(tq).unwrap(); // already enabled
    unsafe { registry.apply_queued().unwrap() };
    assert_eq!(std::hint::black_box(fq(0)), 204);

    // Bulk queue helpers.
    registry.queue_disable_all();
    unsafe { registry.apply_queued().unwrap() };
    assert_eq!(std::hint::black_box(fp(0)), 3);
    assert_eq!(std::hint::black_box(fq(0)), 4);
}
