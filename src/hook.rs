//! A single inline hook.

use crate::arch::{self, Boundary};
use crate::error::Result;
use crate::freeze::{self, Plan, Remap};
use crate::memory::{self, ExecBuffer};

/// Bytes reserved for a trampoline. One page is far more than any prologue plus
/// its relocated out-of-line data can require.
const TRAMPOLINE_CAPACITY: usize = 4096;

/// A single inline hook over one function.
///
/// While [enabled](Hook::enable), calls to the target are redirected to the
/// detour. The original function stays reachable through the
/// [trampoline](Hook::trampoline). The hook is disabled and its trampoline
/// released when the `Hook` is dropped.
///
/// Enabling, disabling, and dropping the hook freeze every other thread for the
/// duration of the patch (see the `freeze` module), so a thread executing the
/// target concurrently is handled safely.
pub struct Hook {
    target: *mut u8,
    trampoline: ExecBuffer,
    /// Original bytes overwritten by the jump (`stolen_len` long).
    original: Vec<u8>,
    /// The absolute jump that redirects the target to the detour.
    patch: [u8; arch::JUMP_SIZE],
    /// Boundary map for instruction-pointer fix-ups during a patch.
    boundaries: Vec<Boundary>,
    enabled: bool,
    /// Whether the hook was ever enabled. If not, no thread can be inside the
    /// trampoline, so teardown can skip the stop-the-world evacuation.
    ever_enabled: bool,
    /// A change queued for the next batch apply: `Some(true)` to enable,
    /// `Some(false)` to disable, `None` for no pending change.
    pending: Option<bool>,
}

// SAFETY: a `Hook` only holds process-wide addresses and an owned mapping, with
// no thread-affinity, so ownership may move between threads. Shared access is
// synchronized externally (see `Registry`).
unsafe impl Send for Hook {}

impl Hook {
    /// Builds a hook over `target`, redirecting to `detour`, without enabling it.
    ///
    /// # Safety
    ///
    /// * `target` must point to the first byte of a real function.
    /// * `detour` must be ABI-compatible with the target.
    /// * Once [enabled](Hook::enable), the first 14 bytes of the target are
    ///   overwritten. Other threads are frozen during the patch, so concurrent
    ///   execution of the target is safe, but a thread that blocks the freeze
    ///   signal will cause the operation to time out.
    pub unsafe fn new(target: *mut u8, detour: *const u8) -> Result<Self> {
        let trampoline = ExecBuffer::new(TRAMPOLINE_CAPACITY)?;

        // SAFETY: `target` points to a readable function prologue per contract.
        let relocation = unsafe { arch::relocate_prologue(target, trampoline.as_ptr() as u64)? };
        trampoline.fill(&relocation.code)?;

        // SAFETY: the first `stolen_len` bytes of `target` are readable code.
        let original = unsafe {
            std::slice::from_raw_parts(target as *const u8, relocation.stolen_len)
        }
        .to_vec();

        let patch = arch::absolute_jump(detour as u64);

        Ok(Hook {
            target,
            trampoline,
            original,
            patch,
            boundaries: relocation.boundaries,
            enabled: false,
            ever_enabled: false,
            pending: None,
        })
    }

    /// The target address this hook was created for.
    pub fn target(&self) -> *const u8 {
        self.target
    }

    /// A pointer to the trampoline. Cast it to the target's function type to
    /// call the original (unhooked) implementation. It stays valid until the
    /// hook is dropped.
    pub fn trampoline(&self) -> *const u8 {
        self.trampoline.as_ptr()
    }

    /// Whether the hook is currently installed.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// The change queued for the next batch apply, if any.
    pub(crate) fn pending(&self) -> Option<bool> {
        self.pending
    }

    /// Queues (or clears) a state change for the next batch apply.
    pub(crate) fn set_pending(&mut self, pending: Option<bool>) {
        self.pending = pending;
    }

    /// Describes how to move this hook to `enable`d state under a freeze, without
    /// applying anything: the relocation [`Plan`] and the bytes to write over the
    /// target. Used by [`Registry`](crate::Registry) to assemble a batch that a
    /// single stop-the-world applies atomically.
    pub(crate) fn transition(&self, enable: bool) -> (Plan<'_>, &[u8]) {
        let plan = Plan {
            target: self.target as u64,
            trampoline: self.trampoline.as_ptr() as u64,
            boundaries: &self.boundaries,
            mode: if enable { Remap::Forward } else { Remap::None },
        };
        let bytes = if enable { &self.patch[..] } else { &self.original[..] };
        (plan, bytes)
    }

    /// Records the result of an applied batch transition.
    pub(crate) fn mark_applied(&mut self, enabled: bool) {
        self.enabled = enabled;
        if enabled {
            self.ever_enabled = true;
        }
        self.pending = None;
    }

    /// Installs the jump, redirecting the target to the detour. Idempotent.
    ///
    /// Every other thread is frozen while the prologue is overwritten; a thread
    /// caught inside the prologue is relocated to the trampoline.
    ///
    /// # Safety
    ///
    /// The detour must remain ABI-compatible with the target (established at
    /// [`Hook::new`]).
    pub unsafe fn enable(&mut self) -> Result<()> {
        if self.enabled {
            return Ok(());
        }
        let plan = Plan {
            target: self.target as u64,
            trampoline: self.trampoline.as_ptr() as u64,
            boundaries: &self.boundaries,
            mode: Remap::Forward,
        };
        let target = self.target;
        let patch = self.patch;
        // SAFETY: `patch` is a valid 14-byte jump over the target prologue, and
        // all other threads are frozen for the duration of the write.
        freeze::stop_the_world(std::slice::from_ref(&plan), move || unsafe {
            memory::patch_code(target, &patch)
        })?;
        self.enabled = true;
        self.ever_enabled = true;
        Ok(())
    }

    /// Restores the original prologue, disabling the hook. Idempotent.
    ///
    /// Every other thread is frozen while the prologue is restored. The
    /// trampoline is kept alive, so threads still executing inside it are
    /// unaffected.
    ///
    /// # Safety
    ///
    /// Established at [`Hook::new`]; this call itself adds no new obligations.
    pub unsafe fn disable(&mut self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let plan = Plan {
            target: self.target as u64,
            trampoline: self.trampoline.as_ptr() as u64,
            boundaries: &self.boundaries,
            mode: Remap::None,
        };
        let target = self.target;
        // SAFETY: `original` holds the exact bytes previously at `target`, and
        // all other threads are frozen for the duration of the write.
        freeze::stop_the_world(std::slice::from_ref(&plan), || unsafe {
            memory::patch_code(target, &self.original)
        })?;
        self.enabled = false;
        Ok(())
    }
}

impl Drop for Hook {
    fn drop(&mut self) {
        // If the hook was never enabled, no thread can be inside the trampoline,
        // so there is nothing to restore or evacuate before it is unmapped.
        if self.ever_enabled {
            let plan = Plan {
                target: self.target as u64,
                trampoline: self.trampoline.as_ptr() as u64,
                boundaries: &self.boundaries,
                mode: Remap::Reverse,
            };
            let target = self.target;
            let enabled = self.enabled;
            let original = &self.original;
            // Freeze, restore the original bytes if still enabled, and evacuate
            // any thread parked inside the trampoline back to the target before
            // the mapping is released.
            // SAFETY: restoring the saved original bytes is sound; threads are
            // frozen for the write and moved out of the trampoline first.
            let _ = freeze::stop_the_world(std::slice::from_ref(&plan), || {
                if enabled {
                    unsafe { memory::patch_code(target, original) }
                } else {
                    Ok(())
                }
            });
        }
        // `self.trampoline` (the `ExecBuffer`) is unmapped as the struct drops.
    }
}
