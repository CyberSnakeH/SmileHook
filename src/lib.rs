//! # SmileHook
//!
//! Inline function hooking for Linux on **x86-64**, in the spirit of
//! [MinHook](https://github.com/TsudaKageyu/minhook).
//!
//! SmileHook redirects a function by overwriting its prologue with a jump to a
//! *detour*, while preserving the ability to call the original through a
//! *trampoline*. Like MinHook, it is an **in-process** library: it operates on
//! code running in the current process. Injecting code into another process is
//! a separate concern and out of scope here.
//!
//! On x86-64, the entry uses a five-byte relative jump when it can reach
//! the detour or a nearby relay. Otherwise it uses a 14-byte absolute jump.
//!
//! ## Two layers
//!
//! * [`Hook`] — a single, RAII-managed hook. It is disabled and its trampoline
//!   freed automatically when dropped. Use it for scoped, one-off hooks.
//! * [`Registry`] — a thread-safe collection of hooks keyed by target address.
//!   It rejects duplicate hooks and can enable or disable every hook at once.
//!   A process-wide instance is available through [`global`].
//!
//! ## Example
//!
//! ```no_run
//! use std::sync::atomic::{AtomicPtr, Ordering};
//!
//! static ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
//!
//! extern "C" fn add(a: i32, b: i32) -> i32 {
//!     a + b
//! }
//!
//! extern "C" fn add_detour(a: i32, b: i32) -> i32 {
//!     let original: extern "C" fn(i32, i32) -> i32 =
//!         unsafe { std::mem::transmute(ORIGINAL.load(Ordering::SeqCst)) };
//!     original(a, b) + 100
//! }
//!
//! # fn main() -> smilehook::Result<()> {
//! let registry = smilehook::global();
//! let target = add as *const () as *mut u8;
//!
//! // SAFETY: `add_detour` is ABI-compatible with `add`.
//! let trampoline = unsafe { registry.create(target, add_detour as *const () as *const u8)? };
//! ORIGINAL.store(trampoline as *mut u8, Ordering::SeqCst);
//!
//! unsafe { registry.enable(target)? };
//! assert_eq!(add(1, 2), 103);
//! unsafe { registry.disable(target)? };
//! # Ok(())
//! # }
//! ```
//!
//! ## Safety and concurrency
//!
//! Installing a hook patches live, executable code, so the detour **must** be
//! ABI-compatible with the target. The entry write can span multiple bytes non-atomically, so during
//! every enable, disable, and drop SmileHook freezes all other threads (a
//! stop-the-world via a real-time signal) and relocates any thread caught
//! inside the affected bytes. A thread that blocks the freeze signal will cause
//! the operation to fail with [`Error::FreezeTimeout`] instead of hanging.
//!
//! One obligation remains the caller's: do not remove or drop a hook while its
//! detour may still be executing, since that frees the trampoline the detour
//! calls into.

#![warn(missing_docs)]

mod arch;
mod error;
pub mod ffi;
mod freeze;
mod hook;
mod memory;
mod registry;
mod symbol;

pub use error::{Error, Result};
pub use hook::Hook;
pub use registry::{Registry, global};
pub use symbol::symbol_address;
