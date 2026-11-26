//! Isolated process: a deliberately blocked freeze signal must not affect the
//! other integration tests. The worker never executes the target or its detour.

use smilehook::{Error, Registry};
use std::sync::mpsc;

#[inline(never)]
extern "C" fn target(x: i32) -> i32 {
    std::hint::black_box(x).wrapping_add(1)
}

extern "C" fn detour(_: i32) -> i32 {
    42
}

#[test]
fn failed_removal_keeps_the_hook_registered_for_retry() {
    let registry = Registry::new();
    let call: extern "C" fn(i32) -> i32 = std::hint::black_box(target);
    let address = call as *mut u8;
    unsafe {
        registry
            .create(address, detour as *const () as *const u8)
            .unwrap();
        registry.enable(address).unwrap();
    }
    let (ready, running) = mpsc::channel();
    let (release, parked) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        // SAFETY: mask is initialized before use and only this worker's signal
        // mask changes. Exiting the worker also discards its pending signal.
        unsafe {
            let mut mask = std::mem::zeroed();
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, libc::SIGRTMIN() + 4);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()),
                0
            );
        }
        ready.send(()).unwrap();
        let _ = parked.recv();
    });
    running.recv().unwrap();
    let result = unsafe { registry.remove(address) };
    let still_hooked = call(1);
    release.send(()).unwrap();
    worker.join().unwrap();

    assert_eq!(result, Err(Error::FreezeTimeout));
    assert!(registry.is_installed(address));
    assert_eq!(still_hooked, 42);
    unsafe { registry.remove(address).unwrap() };
    assert_eq!(call(1), 2);
    assert!(registry.is_empty());
}
