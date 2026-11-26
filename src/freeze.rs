//! Stop-the-world thread suspension for safe live code patching.
//!
//! Overwriting a function prologue is not atomic, so another thread must not be
//! executing those bytes while they change. This module freezes every other
//! thread in the process for the duration of a patch, mirroring what MinHook
//! does with `SuspendThread` on Windows.
//!
//! ## Mechanism
//!
//! Linux has no in-process "suspend thread" primitive, so we use a real-time
//! signal. The coordinator (the patching thread) enumerates `/proc/self/task`,
//! sends each other thread the [freeze signal](freeze_signal) via `tgkill`, and
//! waits until every one of them has parked inside the signal handler. The
//! handler is async-signal-safe: it parks until released, then uses the published plan
//! to remap its saved registers and stack if the freeze succeeded. A thread that exits before it parks is dropped from
//! the wait set — it is no longer running the target, so it need not be frozen.
//!
//! ## Instruction-pointer and return-address fix-up
//!
//! A frozen thread must not resume on bytes that have changed underneath it. Two
//! things can point into the patched region and both are relocated through the
//! [relocation boundary map](crate::arch::Boundary):
//!
//! * The saved instruction pointer, if the thread was parked inside the prologue
//!   (a signal is always delivered on an instruction boundary, which matches a
//!   boundary in the map).
//! * Return addresses on the thread's stack. If the stolen prologue contains a
//!   `call`, a thread inside the callee has a return address pointing back into
//!   the prologue; once it is overwritten, returning would land on patched code.
//!   The handler relocates these by scanning the innermost frame and walking the
//!   frame-pointer chain within the writable mapping containing the saved RSP.
//!
//! The direction depends on the operation:
//!
//! * [`Remap::Forward`] (enable): an address in `[target, target + patch_len)`
//!   moves to the equivalent offset in the trampoline.
//! * [`Remap::Reverse`] (teardown): an address inside the trampoline moves back
//!   to the equivalent offset in the (restored) target, so the trampoline can
//!   be unmapped safely.
//! * [`Remap::None`] (disable): no fix-up — the restored bytes are the original
//!   ones, so any parked address already resolves to valid code.
//!
//! ## Limitations
//!
//! A thread that has the freeze signal blocked never parks, so the operation
//! aborts with [`Error::FreezeTimeout`] rather than hanging. A changed thread count makes the
//! coordinator release the threads and retry the snapshot before writing. Return-address fix-up relies on frame
//! pointers to walk past the innermost frame; this is the norm for the prologues
//! that contain calls (typically unoptimized builds), which is exactly when it
//! is needed.

mod stack;

use stack::StackMaps;
use std::fs::File;
use std::io::Read;
use std::sync::Mutex;
use std::sync::atomic::Ordering::{AcqRel, Acquire, Release};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicUsize};
use std::time::{Duration, Instant};

use libc::{c_int, c_void};

use crate::arch::Boundary;
use crate::error::{Error, Result};

/// How a frozen thread's instruction pointer should be remapped.
pub(crate) enum Remap {
    /// No remapping (used while restoring the original bytes).
    None,
    /// Move a `RIP` inside the patched region to the trampoline (enable).
    Forward,
    /// Move a `RIP` inside the trampoline back to the target (teardown).
    Reverse,
}

/// Describes a single stop-the-world patch.
pub(crate) struct Plan<'a> {
    /// Address of the target function.
    pub(crate) target: u64,
    /// Number of bytes changed at the entry (5 or 14).
    pub(crate) patch_len: usize,
    /// Optional one-instruction relay. A thread parked there can resume at the
    /// restored entry when the relay is about to be unmapped.
    pub(crate) relay: Option<u64>,
    /// Base address of the trampoline.
    pub(crate) trampoline: u64,
    /// Boundary map between the original prologue and the trampoline.
    pub(crate) boundaries: &'a [Boundary],
    /// How to remap a frozen thread caught in the affected region.
    pub(crate) mode: Remap,
}

impl Plan<'_> {
    fn mode_code(&self) -> u8 {
        match self.mode {
            Remap::None => 0,
            Remap::Forward => 1,
            Remap::Reverse => 2,
        }
    }
}

/// A single patch in the form shared with the signal handler: plain `Copy` data
/// with raw pointers and no lifetimes, so it can be published through an atomic
/// pointer and read from the handler. One [`Plan`] becomes one of these.
#[derive(Clone, Copy)]
struct Frozen {
    target: u64,
    patch_len: usize,
    relay: Option<u64>,
    trampoline: u64,
    boundaries: *const Boundary,
    boundaries_len: usize,
    mode: u8,
}

/// Serializes stop-the-world operations: only one freeze may be in flight.
static FREEZE_LOCK: Mutex<()> = Mutex::new(());

// --- State shared with the signal handler --------------------------------
//
// The low bit closes admission; the remaining bits count parked handlers.
// Closing and counting are a single atomic operation so a late handler cannot
// acquire a reference to plans that the coordinator is about to release.
const CLOSED: usize = 1;
static ADMISSION: AtomicUsize = AtomicUsize::new(CLOSED);
static COORDINATOR: AtomicI32 = AtomicI32::new(0);
static RELEASE: AtomicBool = AtomicBool::new(false);
static REMAP_ON_RELEASE: AtomicBool = AtomicBool::new(false);
// When inspecting stacks, keep user code parked until all handlers finish
// reading the shared mapping snapshot. An epoch also handles immediate retries.
static STACK_MAPS: AtomicPtr<StackMaps> = AtomicPtr::new(std::ptr::null_mut());
static RESUME_EPOCH: AtomicUsize = AtomicUsize::new(0);
static LEFT: AtomicUsize = AtomicUsize::new(0);
static PLANS_PTR: AtomicPtr<Frozen> = AtomicPtr::new(std::ptr::null_mut());
static PLANS_LEN: AtomicUsize = AtomicUsize::new(0);

/// How long to wait for all threads to park before giving up.
const FREEZE_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound, relative to the frozen thread's stack pointer, on how far the
/// frame-pointer walk may follow `rbp`. A return address into the patched region
/// lives only a handful of frames up; this span is a generous safety cap that
/// keeps a corrupt `rbp` from wandering into unmapped memory.
const STACK_WALK_SPAN: u64 = 8 * 1024 * 1024;

/// Maximum number of stack frames the return-address walk will follow.
const MAX_FRAMES: usize = 256;

/// Largest innermost frame (distance from `rsp` to the caller's saved `rbp`) the
/// return-address scan will sweep. Keeps a bogus frame pointer from turning the
/// sweep into an unbounded read; real frames are far smaller.
const INNER_FRAME_CAP: u64 = 64 * 1024;

/// Spin iterations before a waiter starts sleeping. Keeps the common case
/// (threads park almost immediately) fast without burning a core on the rest.
const SPIN_BEFORE_SLEEP: u32 = 64;

/// Sleeps briefly, freeing the CPU so other threads can be scheduled to park.
/// `nanosleep` is async-signal-safe, so this is usable from the signal handler.
fn nap() {
    let request = libc::timespec {
        tv_sec: 0,
        tv_nsec: 50_000,
    }; // 50 µs
    // SAFETY: a valid timespec with a null remainder pointer has no preconditions.
    unsafe { libc::nanosleep(&request, std::ptr::null_mut()) };
}

/// The real-time signal used to park threads. `SIGRTMIN` itself and the next
/// couple of numbers are reserved by the glibc threading implementation, so an
/// offset is used.
fn freeze_signal() -> c_int {
    libc::SIGRTMIN() + 4
}

/// Installs the freeze signal handler exactly once.
fn install_handler() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: a zeroed `sigaction` is valid; we then set a real handler.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = handler as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
        // SAFETY: `action` is fully initialized and the signal number is valid.
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(freeze_signal(), &action, std::ptr::null_mut());
        }
    });
}

/// The signal handler each parked thread runs. Strictly async-signal-safe: only
/// atomic loads/stores, raw memory reads and writes to its own context and stack,
/// integer math, and `nanosleep`.
extern "C" fn handler(_signal: c_int, _info: *mut libc::siginfo_t, context: *mut c_void) {
    // A signal pending from a timed-out freeze can arrive during a later
    // freeze, including on the thread now coordinating it.
    let mut state = ADMISSION.load(Acquire);
    if current_tid() == COORDINATOR.load(Acquire) {
        return;
    }
    loop {
        if state & CLOSED != 0 {
            return;
        }
        match ADMISSION.compare_exchange_weak(state, state + 2, AcqRel, Acquire) {
            Ok(_) => break,
            Err(current) => state = current,
        }
    }
    let mut spins = 0u32;
    while !RELEASE.load(Acquire) {
        if spins < SPIN_BEFORE_SLEEP {
            std::hint::spin_loop();
            spins += 1;
        } else {
            // Sleep rather than spin, so the coordinator and any not-yet-parked
            // threads get the CPU. This is what keeps freezes from starving
            // under load.
            nap();
        }
    }
    if REMAP_ON_RELEASE.load(Acquire) {
        // SAFETY: admission keeps the published plans alive until this handler
        // acknowledges completion, and context belongs to this interrupted thread.
        unsafe { remap_self(context.cast::<libc::ucontext_t>()) };
    }
    let reading_stacks = !STACK_MAPS.load(Acquire).is_null();
    let epoch = RESUME_EPOCH.load(Acquire);
    LEFT.fetch_add(1, AcqRel);
    while reading_stacks && RESUME_EPOCH.load(Acquire) == epoch {
        nap();
    }
}

/// Relocates the current thread's saved instruction pointer **and** any return
/// addresses on its stack that point into a region being patched, according to
/// the published plans (one per hook in the batch).
///
/// Fixing the instruction pointer alone is not enough: if the stolen prologue
/// contains a `call`, a thread that executed it and is now inside the callee has
/// a return address pointing back into the prologue. Once those bytes are
/// overwritten, returning would land on the patched code. So the innermost frame
/// and the frame-pointer chain are searched for return addresses that match a
/// relocation boundary, and they are rewritten the same way the instruction
/// pointer is. Every stack read must fit in the writable mapping containing RSP.
///
/// Stack values are considered only if they match a return site after a CALL.
/// Scanning an innermost frame is heuristic when unwind metadata is unavailable.
///
/// # Safety
///
/// `context` must be the `ucontext_t` of the interrupted thread.
unsafe fn remap_self(context: *mut libc::ucontext_t) {
    let plans_ptr = PLANS_PTR.load(Acquire);
    let plans_len = PLANS_LEN.load(Acquire);
    if plans_ptr.is_null() || plans_len == 0 {
        return;
    }
    // SAFETY: the array outlives the freeze and is immutable during it.
    let plans = unsafe { std::slice::from_raw_parts(plans_ptr, plans_len) };

    // Maps a code address against every plan in the batch. Patched regions never
    // overlap, so the first match wins; `None` means the address is not on a
    // boundary of any region.
    //
    // * Forward (enable): an address inside the overwritten prologue moves to the
    //   equivalent point in the trampoline.
    // * Reverse (teardown): an address inside the trampoline moves back to the
    //   restored target, so the trampoline can be unmapped safely.
    // * None (disable): nothing to remap.
    let remap = |addr: u64, is_ip: bool| -> Option<u64> {
        for plan in plans {
            let target = plan.target;
            let trampoline = plan.trampoline;
            // SAFETY: each plan's boundary slice outlives the freeze.
            let map = unsafe { std::slice::from_raw_parts(plan.boundaries, plan.boundaries_len) };
            match plan.mode {
                1 => {
                    if addr >= target && addr < target + plan.patch_len as u64 {
                        for b in map {
                            if (is_ip || b.follows_call) && target + b.orig_offset as u64 == addr {
                                return Some(trampoline + b.tramp_offset as u64);
                            }
                        }
                    }
                }
                2 => {
                    // A relay is entered only by JMP, so only a saved RIP
                    // (never a return address) can represent execution here.
                    if is_ip && plan.relay == Some(addr) {
                        return Some(target);
                    }
                    for b in map {
                        if (is_ip || b.follows_call) && trampoline + b.tramp_offset as u64 == addr {
                            return Some(target + b.orig_offset as u64);
                        }
                    }
                }
                _ => {}
            }
        }
        None
    };

    // SAFETY: `context` is valid; these indices name its general registers.
    let gregs = unsafe { &mut (*context).uc_mcontext.gregs };
    let rsp = gregs[libc::REG_RSP as usize] as u64;
    let rbp0 = gregs[libc::REG_RBP as usize] as u64;

    // 1) The instruction pointer.
    let rip = gregs[libc::REG_RIP as usize] as u64;
    if let Some(new_rip) = remap(rip, true) {
        gregs[libc::REG_RIP as usize] = new_rip as libc::greg_t;
    }

    // 2) Return addresses on the stack that point into the patched region must be
    //    relocated too: if the stolen prologue contains a `call`, a thread that is
    //    inside the callee has a return address pointing back into the prologue,
    //    and once those bytes change it would resume on patched code.
    //
    //    No stack walk is needed unless some CALL return site is affected.
    //    An optimized caller may use RBP as a general-purpose register. Bound
    //    both the local scan and the two-word frame reads to the writable
    //    mapping containing the interrupted RSP.
    let maps = STACK_MAPS.load(Acquire);
    if maps.is_null() || rsp & 7 != 0 {
        return;
    }
    // SAFETY: the coordinator owns this immutable snapshot until all handlers
    // acknowledge completion; user threads are parked throughout stack reads.
    let Some(stack_end) = (unsafe { &*maps }).stack_end(rsp) else {
        return;
    };
    if rbp0 > rsp && rbp0 <= stack_end && rbp0 - rsp <= INNER_FRAME_CAP && rbp0 & 7 == 0 {
        let mut p = rsp;
        while p < rbp0 {
            let ptr = p as *mut u64;
            // SAFETY: both endpoints are aligned and the whole interval lies
            // inside the writable mapping that contains the interrupted RSP.
            let value = unsafe { ptr.read() };
            if let Some(new_value) = remap(value, false) {
                unsafe { ptr.write(new_value) };
            }
            p += 8;
        }
    }

    let mut rbp = rbp0;
    let span_end = stack_end.min(rsp.saturating_add(STACK_WALK_SPAN));
    for _ in 0..MAX_FRAMES {
        if !stack::frame_fits(rsp, rbp, span_end) {
            break;
        }
        let frame = rbp as *mut u64;
        // SAFETY: both aligned words fit in the interrupted stack's live
        // writable mapping. RBP may be ordinary data in optimized code.
        let return_slot = unsafe { frame.add(1) };
        let return_addr = unsafe { return_slot.read() };
        if let Some(new_addr) = remap(return_addr, false) {
            unsafe { return_slot.write(new_addr) };
        }
        let next = unsafe { frame.read() };
        if next <= rbp {
            break;
        }
        rbp = next;
    }
}

/// Returns the kernel thread id of the calling thread.
fn current_tid() -> libc::pid_t {
    // SAFETY: `gettid` takes no arguments and never fails.
    unsafe { libc::syscall(libc::SYS_gettid) as libc::pid_t }
}

/// Collects the kernel thread ids of every thread except the caller.
fn other_thread_ids(me: libc::pid_t) -> Vec<libc::pid_t> {
    let mut ids = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc/self/task") {
        for entry in entries.flatten() {
            if let Ok(name) = entry.file_name().into_string() {
                if let Ok(tid) = name.parse::<libc::pid_t>() {
                    if tid != me {
                        ids.push(tid);
                    }
                }
            }
        }
    }
    ids
}

/// Field 20 of /proc/self/stat is the kernel's thread-group count. The
/// process name is parenthesized and can itself contain spaces and ')'.
fn thread_count(stat: &[u8]) -> Option<usize> {
    let end = stat.iter().rposition(|&b| b == b')')?;
    let count = stat[end + 1..]
        .split(|b| b.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .nth(17)?;
    std::str::from_utf8(count).ok()?.parse().ok()
}

fn all_threads_accounted_for(stat: &mut File, parked: usize) -> bool {
    // The count is near the start of the record. Read on the coordinating
    // thread into fixed storage, without allocating while peers are parked.
    let mut bytes = [0u8; 4096];
    stat.read(&mut bytes)
        .ok()
        .and_then(|len| thread_count(&bytes[..len]))
        == Some(parked + 1)
}

/// Number of naps between probes for threads that exited before parking.
/// At roughly 50 µs per nap this probes a few times per millisecond.
const PROBE_NAPS: u32 = 32;

/// Waits until every still-living signaled thread has parked. Returns `false` on
/// timeout.
///
/// A signaled thread may exit before it parks — common when sibling threads are
/// finishing, or when a worker terminates. Such a thread is no longer executing
/// the target, so it does not need to be frozen; it is dropped from `pending`
/// (decrementing `expected`) once it disappears. Existence is probed with signal
/// `0`, a bare syscall that neither allocates nor takes locks, so it is safe to
/// call while the other threads are parked.
fn freeze_wait(pending: &mut Vec<libc::pid_t>, expected: &mut usize, pid: libc::pid_t) -> bool {
    let start = Instant::now();
    let mut spins = 0u32;
    let mut naps_since_probe = 0u32;
    loop {
        if (ADMISSION.load(Acquire) >> 1) >= *expected {
            return true;
        }
        if start.elapsed() >= FREEZE_TIMEOUT {
            // Last chance: drop any thread that has exited and re-check.
            prune_exited(pending, expected, pid);
            return (ADMISSION.load(Acquire) >> 1) >= *expected;
        }
        if spins < SPIN_BEFORE_SLEEP {
            std::hint::spin_loop();
            spins += 1;
        } else {
            nap();
            naps_since_probe += 1;
            if naps_since_probe >= PROBE_NAPS {
                naps_since_probe = 0;
                prune_exited(pending, expected, pid);
            }
        }
    }
}

/// Removes threads that have exited from `pending`, decrementing `expected` for
/// each. A parked thread is still alive, so it is never pruned.
fn prune_exited(pending: &mut Vec<libc::pid_t>, expected: &mut usize, pid: libc::pid_t) {
    pending.retain(|&tid| {
        // SAFETY: signal `0` performs only an existence/permission check.
        let alive = unsafe { libc::syscall(libc::SYS_tgkill, pid, tid, 0) } == 0;
        if !alive {
            *expected -= 1;
        }
        alive
    });
}

/// Freezes every other thread, runs `patch`, then resumes them.
///
/// All of `plans` are applied under a **single** freeze: every frozen thread is
/// relocated against each plan, so a batch of hooks can be enabled or disabled
/// atomically with respect to other threads. If no other threads exist, `patch`
/// runs directly. The `patch` closure must not allocate, take locks, or panic —
/// other threads may be parked while holding allocator or library locks.
pub(crate) fn stop_the_world<F: FnOnce() -> Result<()>>(
    plans: &[Plan<'_>],
    patch: F,
) -> Result<()> {
    let _guard = FREEZE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let started = Instant::now();
    loop {
        if started.elapsed() >= FREEZE_TIMEOUT {
            return Err(Error::FreezeTimeout);
        }
        let mut stat = File::open("/proc/self/stat").map_err(|_| Error::FreezeTimeout)?;
        let me = current_tid();
        let others = other_thread_ids(me);
        if others.is_empty() {
            if all_threads_accounted_for(&mut stat, 0) {
                return patch();
            }
            continue;
        }

        install_handler();

        // Lower each plan to the handler-facing `Frozen` form. The vector lives on
        // this stack frame for the whole freeze; it is built here, before admission opens,
        // so the allocation happens while no thread is parked.
        let entries: Vec<Frozen> = plans
            .iter()
            .map(|p| Frozen {
                target: p.target,
                patch_len: p.patch_len,
                relay: p.relay,
                trampoline: p.trampoline,
                boundaries: p.boundaries.as_ptr(),
                boundaries_len: p.boundaries.len(),
                mode: p.mode_code(),
            })
            .collect();

        // A saved stack slot can need rewriting only at the instruction after a
        // CALL. Forward plans exclude the return point just beyond the entry patch.
        let needs_stacks = plans.iter().any(|p| {
            p.boundaries.iter().any(|b| {
                b.follows_call
                    && match p.mode {
                        Remap::Forward => (b.orig_offset as usize) < p.patch_len,
                        Remap::Reverse => true,
                        Remap::None => false,
                    }
            })
        });
        let mut maps = if needs_stacks {
            Some(StackMaps::prepare().map_err(|e| Error::Relocation(e.to_string()))?)
        } else {
            None
        };

        // Open admission after the complete plan and the coordinator ID are visible.
        PLANS_PTR.store(entries.as_ptr().cast_mut(), Release);
        PLANS_LEN.store(entries.len(), Release);
        COORDINATOR.store(me, Release);
        LEFT.store(0, Release);
        RELEASE.store(false, Release);
        ADMISSION.store(0, Release);

        // A short-entry hook can redirect libc's getpid wrapper. tgkill needs
        // the kernel's actual process ID, including while disabling that hook.
        // SAFETY: SYS_getpid takes no arguments.
        let pid = unsafe { libc::syscall(libc::SYS_getpid) as libc::pid_t };
        let signal = freeze_signal();
        // `pending` holds the threads we signaled and are still waiting on. It is
        // allocated before the freeze; nothing here allocates once threads are
        // parked.
        let mut pending: Vec<libc::pid_t> = Vec::with_capacity(others.len());
        for &tid in &others {
            // SAFETY: `tgkill` with a valid pid/tid/signal is safe; a dead thread
            // simply returns an error and is not counted.
            let sent = unsafe { libc::syscall(libc::SYS_tgkill, pid, tid, signal) };
            if sent == 0 {
                pending.push(tid);
            }
        }
        let mut expected = pending.len();

        if !freeze_wait(&mut pending, &mut expected, pid) {
            // Resume with the original contexts: no patch was written.
            finish(false);
            return Err(Error::FreezeTimeout);
        }

        // Concurrent thread creation or exit can make a /proc/self/task directory
        // traversal incomplete. A parked handler represents one live thread until
        // RELEASE. With one coordinator, equality proves all live peers are parked.
        if !all_threads_accounted_for(&mut stat, ADMISSION.load(Acquire) >> 1) {
            finish(false);
            continue;
        }

        if let Some(maps) = &mut maps {
            if !maps.capture() {
                finish(false);
                return Err(Error::Relocation("could not capture stack mappings".into()));
            }
            STACK_MAPS.store(maps, Release);
        }

        let result = patch();
        // A failed reverse patch leaves the old entry live. Forward plans can
        // safely resume through the equivalent trampoline even after a partial
        // batch write; the hooks retain their mappings for retry or teardown.
        let remap = result.is_ok()
            || plans
                .iter()
                .all(|plan| !matches!(plan.mode, Remap::Reverse));
        finish(remap);
        return result;
    }
}

/// Close admission atomically before releasing the parked threads. A handler
/// that won admission owns a reference until LEFT is incremented. In particular
/// we cannot time out that acknowledgement and free memory it may still use.
fn finish(remap: bool) {
    let parked = ADMISSION.fetch_or(CLOSED, AcqRel) >> 1;
    REMAP_ON_RELEASE.store(remap, Release);
    RELEASE.store(true, Release);
    while LEFT.load(Acquire) < parked {
        nap();
    }
    STACK_MAPS.store(std::ptr::null_mut(), Release);
    RESUME_EPOCH.fetch_add(1, Release);
    PLANS_PTR.store(std::ptr::null_mut(), Release);
    PLANS_LEN.store(0, Release);
}

#[cfg(test)]
mod tests {
    use super::thread_count;

    #[test]
    fn reads_thread_count_after_a_name_containing_parentheses_and_spaces() {
        let record = b"123 (a ) b) S 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 27 21";
        assert_eq!(thread_count(record), Some(27));
        assert_eq!(thread_count(b"123 (partial) S 1"), None);
    }
}
