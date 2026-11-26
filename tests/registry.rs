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

    let trampoline = unsafe {
        registry
            .create(target, detour_a as *const () as *const u8)
            .unwrap()
    };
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

    assert_eq!(
        unsafe { registry.enable(target) }.unwrap_err(),
        Error::NotFound
    );
    assert_eq!(
        unsafe { registry.disable(target) }.unwrap_err(),
        Error::NotFound
    );
    assert_eq!(
        unsafe { registry.remove(target) }.unwrap_err(),
        Error::NotFound
    );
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

    let trampoline_x = unsafe {
        registry
            .create(tx, detour_x as *const () as *const u8)
            .unwrap()
    };
    let trampoline_y = unsafe {
        registry
            .create(ty, detour_y as *const () as *const u8)
            .unwrap()
    };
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

    let trampoline_p = unsafe {
        registry
            .create(tp, detour_p as *const () as *const u8)
            .unwrap()
    };
    let trampoline_q = unsafe {
        registry
            .create(tq, detour_q as *const () as *const u8)
            .unwrap()
    };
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
        registry
            .queue_enable(target_unknown as *const () as *mut u8)
            .unwrap_err(),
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

#[test]
fn partial_batch_keeps_successful_hooks_and_failed_requests() {
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd};

    // Map a harmless function from a read-only shared file description. Linux
    // can execute it, but mprotect cannot grant write access to this mapping.
    let fd = unsafe { libc::memfd_create(c"smilehook-test".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0);
    let mut backing = unsafe { File::from_raw_fd(fd) };
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    backing.set_len(page as u64).unwrap();
    backing.write_all(&[0xb8, 7, 0, 0, 0, 0xc3]).unwrap(); // mov eax,7; ret
    let readonly = File::open(format!("/proc/self/fd/{fd}")).unwrap();
    let blocked = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            page,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_SHARED,
            readonly.as_raw_fd(),
            0,
        )
    };
    assert_ne!(blocked, libc::MAP_FAILED);

    // This target belongs exclusively to this test, even when tests run in parallel.
    #[inline(never)]
    extern "C" fn writable(x: i32) -> i32 {
        std::hint::black_box(x).wrapping_add(17)
    }
    extern "C" fn detour(_: i32) -> i32 {
        42
    }

    let call: extern "C" fn(i32) -> i32 = std::hint::black_box(writable);
    let target = call as *mut u8;
    let blocked = blocked.cast::<u8>();
    let read_only_call: extern "C" fn(i32) -> i32 = unsafe { std::mem::transmute(blocked) };
    let registry = Registry::new();
    // SAFETY: both targets implement the integer C ABI and outlive the hooks.
    unsafe {
        for entry in [target, blocked] {
            registry
                .create(entry, detour as *const () as *const u8)
                .unwrap();
            registry.queue_enable(entry).unwrap();
        }
        assert_eq!(registry.apply_queued(), Err(Error::ProtectionFailed));
        assert_eq!((call(1), read_only_call(1)), (42, 7));
        // Retry the failing enable alongside a disable of the successful hook.
        registry.queue_disable(target).unwrap();
        assert_eq!(registry.apply_queued(), Err(Error::ProtectionFailed));
        assert_eq!((call(1), read_only_call(1)), (18, 7));
        registry.queue_disable(blocked).unwrap();
        registry.apply_queued().unwrap();
        registry.remove(blocked).unwrap();
        registry.remove(target).unwrap();
        assert_eq!(libc::munmap(blocked.cast(), page), 0);
    }
}
