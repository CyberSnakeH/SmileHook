//! Stress test for thread-safe patching. Worker threads hammer a target in a
//! tight loop while the main thread repeatedly enables and disables the hook.
//!
//! Each call must observe either the original value or the hooked value — never
//! a torn result — and the process must not crash on a half-written prologue.
//! Without the stop-the-world freeze this test reliably faults; with it, every
//! observed value is valid.

use smilehook::Registry;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

static TS_ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

/// Identity over `x` (computed as `3x - 2x`), written with several `black_box`
/// steps so the prologue is comfortably longer than the 14-byte patch in both
/// debug and release builds.
#[inline(never)]
extern "C" fn ts_target(x: i32) -> i32 {
    let a = std::hint::black_box(x);
    let b = std::hint::black_box(a.wrapping_mul(3));
    let c = std::hint::black_box(b.wrapping_sub(a.wrapping_mul(2)));
    std::hint::black_box(c)
}

extern "C" fn ts_detour(x: i32) -> i32 {
    let original: extern "C" fn(i32) -> i32 =
        unsafe { std::mem::transmute(TS_ORIGINAL.load(Ordering::SeqCst)) };
    original(x) + 1000
}

#[test]
fn concurrent_calls_during_toggling_stay_valid() {
    let registry = Registry::new();
    let target = ts_target as *const () as *mut u8;

    let trampoline = unsafe {
        registry
            .create(target, ts_detour as *const () as *const u8)
            .unwrap()
    };
    TS_ORIGINAL.store(trampoline as *mut u8, Ordering::SeqCst);

    let stop = Arc::new(AtomicBool::new(false));
    let saw_invalid = Arc::new(AtomicBool::new(false));

    let mut workers = Vec::new();
    for _ in 0..3 {
        let stop = Arc::clone(&stop);
        let saw_invalid = Arc::clone(&saw_invalid);
        workers.push(std::thread::spawn(move || {
            let f: extern "C" fn(i32) -> i32 = std::hint::black_box(ts_target);
            while !stop.load(Ordering::Relaxed) {
                let value = f(7);
                // 7 = original, 1007 = hooked. Anything else is a torn read.
                if value != 7 && value != 1007 {
                    saw_invalid.store(true, Ordering::SeqCst);
                    break;
                }
            }
        }));
    }

    for _ in 0..200 {
        unsafe { registry.enable(target).unwrap() };
        unsafe { registry.disable(target).unwrap() };
    }

    stop.store(true, Ordering::Relaxed);
    for worker in workers {
        worker.join().unwrap();
    }

    assert!(
        !saw_invalid.load(Ordering::SeqCst),
        "a worker observed a torn return value",
    );

    unsafe { registry.remove(target).unwrap() };
}

// --- Batch apply under concurrency ----------------------------------------
//
// Two targets are hammered by worker threads while the main thread flips both
// at once with `queue_*` + `apply_queued`. A single freeze must cover both
// patches, so every call still observes only its original or hooked value.

static B1_ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static B2_ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

#[inline(never)]
extern "C" fn b1_target(x: i32) -> i32 {
    let a = std::hint::black_box(x);
    let b = std::hint::black_box(a.wrapping_mul(5));
    std::hint::black_box(b.wrapping_sub(a.wrapping_mul(4)))
}

#[inline(never)]
extern "C" fn b2_target(x: i32) -> i32 {
    let a = std::hint::black_box(x);
    let b = std::hint::black_box(a.wrapping_mul(9));
    std::hint::black_box(b.wrapping_sub(a.wrapping_mul(8)))
}

extern "C" fn b1_detour(x: i32) -> i32 {
    let original: extern "C" fn(i32) -> i32 =
        unsafe { std::mem::transmute(B1_ORIGINAL.load(Ordering::SeqCst)) };
    original(x) + 1000
}

extern "C" fn b2_detour(x: i32) -> i32 {
    let original: extern "C" fn(i32) -> i32 =
        unsafe { std::mem::transmute(B2_ORIGINAL.load(Ordering::SeqCst)) };
    original(x) + 2000
}

#[test]
fn concurrent_batch_apply_stays_valid() {
    let registry = Registry::new();
    let t1 = b1_target as *const () as *mut u8;
    let t2 = b2_target as *const () as *mut u8;

    let tr1 = unsafe {
        registry
            .create(t1, b1_detour as *const () as *const u8)
            .unwrap()
    };
    let tr2 = unsafe {
        registry
            .create(t2, b2_detour as *const () as *const u8)
            .unwrap()
    };
    B1_ORIGINAL.store(tr1 as *mut u8, Ordering::SeqCst);
    B2_ORIGINAL.store(tr2 as *mut u8, Ordering::SeqCst);

    let stop = Arc::new(AtomicBool::new(false));
    let saw_invalid = Arc::new(AtomicBool::new(false));

    let mut workers = Vec::new();
    for _ in 0..3 {
        let stop = Arc::clone(&stop);
        let saw_invalid = Arc::clone(&saw_invalid);
        workers.push(std::thread::spawn(move || {
            let f1: extern "C" fn(i32) -> i32 = std::hint::black_box(b1_target);
            let f2: extern "C" fn(i32) -> i32 = std::hint::black_box(b2_target);
            while !stop.load(Ordering::Relaxed) {
                let v1 = f1(7); // 7 original, 1007 hooked
                let v2 = f2(7); // 7 original, 2007 hooked
                if (v1 != 7 && v1 != 1007) || (v2 != 7 && v2 != 2007) {
                    saw_invalid.store(true, Ordering::SeqCst);
                    break;
                }
            }
        }));
    }

    for _ in 0..200 {
        registry.queue_enable(t1).unwrap();
        registry.queue_enable(t2).unwrap();
        unsafe { registry.apply_queued().unwrap() };
        registry.queue_disable_all();
        unsafe { registry.apply_queued().unwrap() };
    }

    stop.store(true, Ordering::Relaxed);
    for worker in workers {
        worker.join().unwrap();
    }

    assert!(
        !saw_invalid.load(Ordering::SeqCst),
        "a worker observed a torn return value during a batch apply",
    );

    registry.queue_disable_all();
    unsafe { registry.apply_queued().unwrap() };
    unsafe { registry.remove(t1).unwrap() };
    unsafe { registry.remove(t2).unwrap() };
}

#[test]
fn calls_from_new_and_exiting_threads_survive_patching() {
    use std::sync::Barrier;

    #[inline(never)]
    extern "C" fn target(x: i32) -> i32 {
        std::hint::black_box(x).wrapping_add(3)
    }
    extern "C" fn detour(_: i32) -> i32 {
        42
    }

    let call: extern "C" fn(i32) -> i32 = std::hint::black_box(target);
    let entry = call as *mut u8;
    let registry = Registry::new();
    unsafe {
        registry
            .create(entry, detour as *const () as *const u8)
            .unwrap()
    };
    let start = Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            for _ in 0..64 {
                // Exiting and starting callers change /proc/self/task while
                // the coordinator is enumerating threads for its next patch.
                std::thread::spawn(move || {
                    for _ in 0..256 {
                        assert!(matches!(call(7), 10 | 42));
                    }
                })
                .join()
                .unwrap();
            }
        });
        start.wait();
        for _ in 0..64 {
            unsafe { registry.enable(entry).unwrap() };
            assert_eq!(call(7), 42);
            unsafe { registry.disable(entry).unwrap() };
            assert_eq!(call(7), 10);
        }
    });
    unsafe { registry.remove(entry).unwrap() };
}
