//! A single inline hook.

use std::mem::ManuallyDrop;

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
/// released on successful teardown. If teardown fails, `Drop` keeps the
/// mapping alive because the entry or a paused thread may still reach it.
///
/// Enabling, disabling, and dropping the hook freeze every other thread for the
/// duration of the patch (see the `freeze` module), so a thread executing the
/// target concurrently is handled safely.
pub struct Hook {
    target: *mut u8,
    /// One mapping holds the optional relay followed by the callable trampoline.
    /// Release it only after every live reference to its code has been evacuated.
    buffer: ManuallyDrop<ExecBuffer>,
    trampoline_offset: usize,
    /// Original bytes overwritten by the entry jump.
    original: Vec<u8>,
    /// Encoded entry jump to either the detour or the relay.
    patch: Vec<u8>,
    /// Boundary map for instruction-pointer fix-ups during a patch.
    boundaries: Vec<Boundary>,
    enabled: bool,
    /// Set before an enable attempt so teardown evacuates the trampoline,
    /// including after a batch in which only some writes succeeded.
    needs_evacuation: bool,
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
    /// * Once [enabled](Hook::enable), the first 5 or 14 bytes of the target are
    ///   overwritten. Other threads are frozen during the patch, so concurrent
    ///   execution of the target is safe, but a thread that blocks the freeze
    ///   signal will cause the operation to time out.
    pub unsafe fn new(target: *mut u8, detour: *const u8) -> Result<Self> {
        let buffer = ExecBuffer::near(TRAMPOLINE_CAPACITY, target as usize)?;
        // SAFETY: the target and detour contracts are inherited from the caller.
        unsafe { Self::with_buffer(target, detour, buffer) }
    }

    /// Select an entry jump using the actual mapping address. A nearby detour
    /// needs no relay. For a distant detour, put a single absolute jump at the
    /// start of the mapping if the entry can reach it. Otherwise use that same
    /// absolute encoding directly at the target.
    unsafe fn with_buffer(target: *mut u8, detour: *const u8, buffer: ExecBuffer) -> Result<Self> {
        let mut code = Vec::new();
        let patch = if let Some(jump) = arch::relative_jump(target as u64, detour as u64) {
            jump.to_vec()
        } else if let Some(jump) = arch::relative_jump(target as u64, buffer.as_ptr() as u64) {
            code.extend_from_slice(&arch::absolute_jump(detour as u64));
            jump.to_vec()
        } else {
            arch::absolute_jump(detour as u64).to_vec()
        };

        let trampoline_offset = code.len();
        let trampoline_ip = buffer.as_ptr() as u64 + trampoline_offset as u64;
        // SAFETY: the target is readable by contract. Relocate complete
        // instructions even when the last one straddles the end of the patch.
        let relocation = unsafe { arch::relocate_prologue(target, trampoline_ip, patch.len())? };
        debug_assert!(relocation.stolen_len >= patch.len());
        code.extend_from_slice(&relocation.code);
        buffer.fill(&code)?;

        // SAFETY: the relocator decoded at least patch.len() readable bytes.
        // Save and restore only the bytes we actually change.
        let original = unsafe { std::slice::from_raw_parts(target, patch.len()) }.to_vec();

        Ok(Hook {
            target,
            buffer: ManuallyDrop::new(buffer),
            trampoline_offset,
            original,
            patch,
            boundaries: relocation.boundaries,
            enabled: false,
            needs_evacuation: false,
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
        self.buffer.as_ptr().wrapping_add(self.trampoline_offset)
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
    pub(crate) fn transition(&mut self, enable: bool) -> (Plan<'_>, &[u8]) {
        self.needs_evacuation |= enable;
        let mode = if enable { Remap::Forward } else { Remap::None };
        let bytes = if enable {
            &self.patch[..]
        } else {
            &self.original[..]
        };
        (self.plan(mode), bytes)
    }

    fn plan(&self, mode: Remap) -> Plan<'_> {
        Plan {
            target: self.target as u64,
            patch_len: self.patch.len(),
            trampoline: self.trampoline() as u64,
            relay: (self.trampoline_offset != 0).then_some(self.buffer.as_ptr() as u64),
            boundaries: &self.boundaries,
            mode,
        }
    }

    /// Records the result of an applied batch transition.
    pub(crate) fn mark_applied(&mut self, enabled: bool) {
        self.enabled = enabled;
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
        let target = self.target;
        let (plan, patch) = self.transition(true);
        // SAFETY: the entry jump fits the prologue. Other threads are parked.
        freeze::stop_the_world(std::slice::from_ref(&plan), || unsafe {
            memory::patch_code(target, patch)
        })?;
        self.enabled = true;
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
        let target = self.target;
        let (plan, original) = self.transition(false);
        // SAFETY: these are the original entry bytes. Other threads are parked.
        freeze::stop_the_world(std::slice::from_ref(&plan), || unsafe {
            memory::patch_code(target, original)
        })?;
        self.enabled = false;
        Ok(())
    }

    /// Restore the entry and evacuate the mapping. Explicit removal can return
    /// an error and retry while the registry still owns the hook.
    pub(crate) fn teardown(&mut self) -> Result<()> {
        if self.needs_evacuation {
            let plan = self.plan(Remap::Reverse);
            freeze::stop_the_world(std::slice::from_ref(&plan), || {
                if self.enabled {
                    // SAFETY: all peers are parked, and these are the original entry bytes.
                    unsafe { memory::patch_code(self.target, &self.original) }
                } else {
                    Ok(())
                }
            })?;
            self.enabled = false;
            self.needs_evacuation = false;
        }
        Ok(())
    }
}

impl Drop for Hook {
    fn drop(&mut self) {
        // Drop cannot return an error. Preserve code which may still be reachable.
        if self.teardown().is_err() {
            return;
        }
        // SAFETY: we own this buffer and release it exactly once, after teardown.
        unsafe { ManuallyDrop::drop(&mut self.buffer) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Two disjoint address ranges give deterministic rel32 reachability
    // independent of PIE, ASLR, and proximity of the Rust test executable.
    const LOW: usize = 0x4000_0000;
    const HIGH: usize = 0x4000_0000_0000;
    const RETURN_42: &[u8] = &[0xb8, 42, 0, 0, 0, 0xc3];
    // xor eax,eax; add eax,7; ret. Pad the long variant before the return.
    const SHORT: &[u8] = &[0x31, 0xc0, 0x83, 0xc0, 7, 0xc3];

    #[test]
    fn direct_relay_and_absolute_entries_execute_and_restore() {
        for (detour_hint, far_buffer, patch_len, relay) in [
            (LOW, false, 5, false),
            (HIGH, false, 5, true),
            (HIGH, true, 14, false),
        ] {
            let target = ExecBuffer::near(4096, LOW).unwrap();
            let detour = ExecBuffer::near(4096, detour_hint).unwrap();
            let mut bytes = SHORT[..5].to_vec();
            bytes.resize(patch_len, 0x90);
            bytes.extend_from_slice(&[0xc3, 0xcc]); // ret and adjacent sentinel
            target.fill(&bytes).unwrap();
            detour.fill(RETURN_42).unwrap();
            // SAFETY: both mappings contain C-ABI functions returning an i32
            // and outlive the hook. Force a far mapping only in the fallback
            // case, without reserving an entire 4 GiB window around the target.
            let mut hook = unsafe {
                if far_buffer {
                    let buffer = ExecBuffer::near(4096, HIGH).unwrap();
                    Hook::with_buffer(target.as_ptr().cast_mut(), detour.as_ptr(), buffer)
                } else {
                    Hook::new(target.as_ptr().cast_mut(), detour.as_ptr())
                }
            }
            .unwrap();
            assert_eq!(hook.patch.len(), patch_len);
            assert_eq!(hook.plan(Remap::Reverse).relay.is_some(), relay);
            let call: extern "C" fn() -> i32 = unsafe { std::mem::transmute(target.as_ptr()) };
            let original: extern "C" fn() -> i32 =
                unsafe { std::mem::transmute(hook.trampoline()) };
            unsafe { hook.enable().unwrap() };
            assert_eq!(call(), 42);
            assert_eq!(original(), 7);
            let entry = || unsafe { std::slice::from_raw_parts(target.as_ptr(), bytes.len()) };
            assert_eq!(entry()[0], if patch_len == 5 { 0xe9 } else { 0xff });
            assert_eq!(&entry()[patch_len..], &bytes[patch_len..]);
            unsafe { hook.disable().unwrap() };
            assert_eq!(entry(), bytes);
            unsafe { hook.enable().unwrap() };
            drop(hook);
            assert_eq!(entry(), bytes);
            assert_eq!(call(), 7);
        }
    }

    #[test]
    fn relocated_rip_load_reads_the_original_data() {
        let text = ExecBuffer::new(4096).unwrap();
        // mov eax,[rip+1]; ret; .long 0x12345678
        text.fill(&[0x8b, 5, 1, 0, 0, 0, 0xc3, 0x78, 0x56, 0x34, 0x12])
            .unwrap();
        let detour = ExecBuffer::near(4096, text.as_ptr() as usize).unwrap();
        detour.fill(RETURN_42).unwrap();
        // SAFETY: the functions return i32 and the data outlives the hook.
        let mut hook = unsafe { Hook::new(text.as_ptr().cast_mut(), detour.as_ptr()) }.unwrap();
        let call: extern "C" fn() -> i32 = unsafe { std::mem::transmute(text.as_ptr()) };
        let original: extern "C" fn() -> i32 = unsafe { std::mem::transmute(hook.trampoline()) };
        unsafe { hook.enable().unwrap() };
        assert_eq!(call(), 42);
        assert_eq!(original(), 0x12345678);
        unsafe { hook.disable().unwrap() };
        assert_eq!(call(), 0x12345678);
    }

    #[test]
    fn distant_trampoline_preserves_call_and_return_destination() {
        let text = ExecBuffer::new(4096).unwrap();
        // call helper; add eax,1; ret; helper: mov eax,7; ret
        let mut body = vec![
            0xe8, 4, 0, 0, 0, 0x83, 0xc0, 1, 0xc3, 0xb8, 7, 0, 0, 0, 0xc3,
        ];
        let detour = text.as_ptr().wrapping_add(body.len());
        body.extend_from_slice(RETURN_42);
        text.fill(&body).unwrap();
        let far = ExecBuffer::near(4096, (text.as_ptr() as usize) ^ (1 << 40)).unwrap();
        assert!(arch::relative_jump(far.as_ptr() as u64, text.as_ptr() as u64).is_none());
        // SAFETY: the entry and detour share a page, so only the trampoline
        // moves out of range. iced rewrites its call and jump back.
        let mut hook = unsafe { Hook::with_buffer(text.as_ptr().cast_mut(), detour, far) }.unwrap();
        let call: extern "C" fn() -> i32 = unsafe { std::mem::transmute(text.as_ptr()) };
        let original: extern "C" fn() -> i32 = unsafe { std::mem::transmute(hook.trampoline()) };
        unsafe { hook.enable().unwrap() };
        assert_eq!(call(), 42);
        assert_eq!(original(), 8);
        drop(hook);
        assert_eq!(call(), 8);
    }

    #[test]
    fn five_byte_patch_handles_instruction_and_page_boundaries() {
        // lea eax,[rdi+1]; add eax,2; ret. Byte 5 cuts through the add.
        const BODY: &[u8] = &[0x8d, 0x47, 1, 0x83, 0xc0, 2, 0xc3];
        let page = memory::page_size();
        for first_len in [BODY.len(), 4] {
            let text = ExecBuffer::new(2 * page).unwrap();
            text.fill(RETURN_42).unwrap();
            let entry = text.as_ptr().wrapping_add(page - first_len).cast_mut();
            // SAFETY: the complete function fits in the two owned pages.
            unsafe { std::ptr::copy_nonoverlapping(BODY.as_ptr(), entry, BODY.len()) };
            if first_len == BODY.len() {
                // No decoder lookahead is allowed beyond this very short function.
                let guard = text.as_ptr().wrapping_add(page).cast_mut().cast();
                assert_eq!(unsafe { libc::mprotect(guard, page, libc::PROT_NONE) }, 0);
            }
            // SAFETY: both C-ABI functions and the complete original remain mapped.
            let mut hook = unsafe { Hook::new(entry, text.as_ptr()).unwrap() };
            let original: extern "C" fn(i32) -> i32 =
                unsafe { std::mem::transmute(hook.trampoline()) };
            let call: extern "C" fn(i32) -> i32 = unsafe { std::mem::transmute(entry) };
            unsafe { hook.enable().unwrap() };
            assert_eq!(call(10), 42);
            assert_eq!(original(10), 13);
            assert_eq!(
                unsafe { std::slice::from_raw_parts(entry.add(5), 2) },
                &BODY[5..]
            );
            unsafe { hook.disable().unwrap() };
            assert_eq!(call(10), 13);
            assert_eq!(
                unsafe { std::slice::from_raw_parts(entry, BODY.len()) },
                BODY
            );
        }
    }

    #[test]
    fn entry_thresholds_preserve_the_adjacent_function() {
        // Lay out 16 targets of increasing length. Each RET is immediately
        // followed by a second, callable function: padding cannot hide overruns.
        let text = ExecBuffer::new(memory::page_size()).unwrap();
        let mut image = Vec::new();
        let mut offsets = Vec::new();
        for len in 1..=16 {
            let start = image.len();
            offsets.push(start);
            image.resize(start + len, 0x90);
            if len >= 3 {
                image[start..start + 2].copy_from_slice(&[0x31, 0xc0]); // xor eax,eax
            }
            image[start + len - 1] = 0xc3;
            image.extend_from_slice(RETURN_42);
        }
        text.fill(&image).unwrap();
        let far_hint = (text.as_ptr() as usize) ^ (1 << 40);
        let far_detour = ExecBuffer::near(memory::page_size(), far_hint).unwrap();
        far_detour.fill(RETURN_42).unwrap();
        assert!(arch::relative_jump(text.as_ptr() as u64, far_detour.as_ptr() as u64).is_none());

        for (index, &start) in offsets.iter().enumerate() {
            let len = index + 1;
            let entry = text.as_ptr().wrapping_add(start).cast_mut();
            let neighbor = entry.wrapping_add(len);
            let adjacent: extern "C" fn() -> i32 = unsafe { std::mem::transmute(neighbor) };
            let live_image = || unsafe { std::slice::from_raw_parts(text.as_ptr(), image.len()) };
            for width in [5, 14] {
                // SAFETY: fixtures are readable executable functions. Shorter
                // than three bytes is only tested for refusal, never executed.
                let result = if width == 5 {
                    unsafe { Hook::new(entry, neighbor) }
                } else {
                    let far = ExecBuffer::near(memory::page_size(), far_hint).unwrap();
                    assert!(arch::relative_jump(entry as u64, far.as_ptr() as u64).is_none());
                    unsafe { Hook::with_buffer(entry, far_detour.as_ptr(), far) }
                };
                if len < width {
                    assert!(
                        matches!(result, Err(crate::Error::PrologueTooShort)),
                        "len={len}, width={width}"
                    );
                } else {
                    let mut hook = result.unwrap();
                    assert_eq!(hook.patch.len(), width);
                    let call: extern "C" fn() -> i32 = unsafe { std::mem::transmute(entry) };
                    let original: extern "C" fn() -> i32 =
                        unsafe { std::mem::transmute(hook.trampoline()) };
                    unsafe { hook.enable().unwrap() };
                    assert_eq!((call(), original(), adjacent()), (42, 0, 42));
                    assert_eq!(&live_image()[start + width..], &image[start + width..]);
                    unsafe { hook.disable().unwrap() };
                    assert_eq!(call(), 0);
                }
                assert_eq!(adjacent(), 42);
                assert_eq!(live_image(), image);
            }
        }
    }

    #[test]
    fn refuses_entry_shorter_than_five_bytes() {
        let target = ExecBuffer::new(4096).unwrap();
        target.fill(&[0x31, 0xc0, 0xc3, 0xcc, 0xcc]).unwrap();
        // SAFETY: xor eax,eax; ret is a complete function. Using the same
        // address as the detour guarantees the minimum five-byte entry size.
        let hook = unsafe { Hook::new(target.as_ptr().cast_mut(), target.as_ptr()) };
        assert!(matches!(hook, Err(crate::Error::PrologueTooShort)));
    }
}
