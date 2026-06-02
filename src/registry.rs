//! A thread-safe registry of inline hooks.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use crate::error::{Error, Result};
use crate::hook::Hook;
use crate::{freeze, memory};

/// A thread-safe collection of inline hooks, keyed by target address.
///
/// The registry rejects a second hook on an address that is already hooked and
/// can enable or disable every hook at once. Removing a hook — or dropping the
/// registry — restores the original code and frees the trampoline.
///
/// A process-wide instance is available through [`global`].
///
/// # Concurrency
///
/// All operations are internally synchronized, so a `Registry` may be shared
/// across threads (e.g. as a `static`). The mutex only serializes registry
/// bookkeeping; it does **not** prevent other threads from executing a target
/// while it is being patched. See the crate-level safety notes.
pub struct Registry {
    hooks: Mutex<HashMap<usize, Hook>>,
}

impl Registry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Registry { hooks: Mutex::new(HashMap::new()) }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<usize, Hook>> {
        // A panic while holding the lock cannot leave the map in an unsound
        // state (operations are short and self-contained), so recovering from
        // poisoning is safe and keeps the registry usable.
        self.hooks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Creates a disabled hook over `target`, redirecting to `detour`, and
    /// returns a trampoline pointer for calling the original.
    ///
    /// Returns [`Error::AlreadyHooked`] if `target` is already registered.
    ///
    /// # Safety
    ///
    /// `target` must point to a real function and `detour` must be
    /// ABI-compatible with it (see [`Hook::new`]).
    pub unsafe fn create(&self, target: *mut u8, detour: *const u8) -> Result<*const u8> {
        let mut hooks = self.lock();
        let key = target as usize;
        if hooks.contains_key(&key) {
            return Err(Error::AlreadyHooked);
        }
        // SAFETY: forwarded to this function's contract.
        let hook = unsafe { Hook::new(target, detour)? };
        let trampoline = hook.trampoline();
        hooks.insert(key, hook);
        Ok(trampoline)
    }

    /// Resolves `symbol` with [`symbol_address`](crate::symbol_address) and
    /// creates a disabled hook over it, returning a trampoline pointer.
    ///
    /// Returns [`Error::SymbolNotFound`] if the symbol cannot be resolved, or
    /// [`Error::AlreadyHooked`] if its address is already registered.
    ///
    /// # Safety
    ///
    /// `detour` must be ABI-compatible with the resolved function (see
    /// [`Hook::new`]).
    pub unsafe fn create_by_symbol(&self, symbol: &str, detour: *const u8) -> Result<*const u8> {
        let target = crate::symbol::symbol_address(symbol)?;
        // SAFETY: forwarded to this function's contract.
        unsafe { self.create(target, detour) }
    }

    /// Enables the hook on `target`. Returns [`Error::NotFound`] if none exists.
    ///
    /// # Safety
    ///
    /// No other thread may execute the target's prologue during the patch.
    pub unsafe fn enable(&self, target: *mut u8) -> Result<()> {
        let mut hooks = self.lock();
        let hook = hooks.get_mut(&(target as usize)).ok_or(Error::NotFound)?;
        // SAFETY: forwarded to this function's contract.
        unsafe { hook.enable() }
    }

    /// Disables the hook on `target`. Returns [`Error::NotFound`] if none exists.
    ///
    /// # Safety
    ///
    /// No other thread may execute the target's prologue during the patch.
    pub unsafe fn disable(&self, target: *mut u8) -> Result<()> {
        let mut hooks = self.lock();
        let hook = hooks.get_mut(&(target as usize)).ok_or(Error::NotFound)?;
        // SAFETY: forwarded to this function's contract.
        unsafe { hook.disable() }
    }

    /// Enables every registered hook.
    ///
    /// Every hook is attempted; the first error encountered, if any, is
    /// returned after the pass completes.
    ///
    /// # Safety
    ///
    /// No other thread may execute any target's prologue during the patches.
    pub unsafe fn enable_all(&self) -> Result<()> {
        let mut hooks = self.lock();
        let mut first_error = None;
        for hook in hooks.values_mut() {
            // SAFETY: forwarded to this function's contract.
            if let Err(e) = unsafe { hook.enable() } {
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Disables every registered hook.
    ///
    /// Every hook is attempted; the first error encountered, if any, is
    /// returned after the pass completes.
    ///
    /// # Safety
    ///
    /// No other thread may execute any target's prologue during the patches.
    pub unsafe fn disable_all(&self) -> Result<()> {
        let mut hooks = self.lock();
        let mut first_error = None;
        for hook in hooks.values_mut() {
            // SAFETY: forwarded to this function's contract.
            if let Err(e) = unsafe { hook.disable() } {
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Queues the hook on `target` to be enabled by the next
    /// [`apply_queued`](Registry::apply_queued). Returns [`Error::NotFound`] if
    /// none exists. Queueing changes no code, so it is safe.
    pub fn queue_enable(&self, target: *mut u8) -> Result<()> {
        self.queue(target, true)
    }

    /// Queues the hook on `target` to be disabled by the next
    /// [`apply_queued`](Registry::apply_queued). Returns [`Error::NotFound`] if
    /// none exists. Queueing changes no code, so it is safe.
    pub fn queue_disable(&self, target: *mut u8) -> Result<()> {
        self.queue(target, false)
    }

    fn queue(&self, target: *mut u8, enable: bool) -> Result<()> {
        let mut hooks = self.lock();
        hooks
            .get_mut(&(target as usize))
            .ok_or(Error::NotFound)?
            .set_pending(Some(enable));
        Ok(())
    }

    /// Queues every registered hook to be enabled by the next
    /// [`apply_queued`](Registry::apply_queued).
    pub fn queue_enable_all(&self) {
        for hook in self.lock().values_mut() {
            hook.set_pending(Some(true));
        }
    }

    /// Queues every registered hook to be disabled by the next
    /// [`apply_queued`](Registry::apply_queued).
    pub fn queue_disable_all(&self) {
        for hook in self.lock().values_mut() {
            hook.set_pending(Some(false));
        }
    }

    /// Applies every queued enable/disable under a **single** stop-the-world
    /// freeze, so the whole batch takes effect atomically with respect to other
    /// threads — the analogue of MinHook's `MH_ApplyQueued`. Hooks already in
    /// their requested state are skipped; all pending flags are cleared.
    ///
    /// This is far cheaper than calling [`enable`](Registry::enable) /
    /// [`disable`](Registry::disable) per hook, which freezes once each.
    ///
    /// On the (practically impossible) event of a page-protection failure
    /// mid-batch, patching is best-effort: the first error is returned and the
    /// queue is left intact for a retry.
    ///
    /// # Safety
    ///
    /// No other thread may execute any affected target's prologue except through
    /// the freeze (guaranteed here); each detour must be ABI-compatible with its
    /// target, as established at [`create`](Registry::create).
    pub unsafe fn apply_queued(&self) -> Result<()> {
        let mut hooks = self.lock();

        // Only hooks whose queued state differs from their current one change.
        let changes: Vec<usize> = hooks
            .iter()
            .filter_map(|(&key, hook)| match hook.pending() {
                Some(want) if want != hook.is_enabled() => Some(key),
                _ => None,
            })
            .collect();

        if changes.is_empty() {
            for hook in hooks.values_mut() {
                hook.set_pending(None);
            }
            return Ok(());
        }

        // Assemble the batch. The plans and write slices borrow the hooks
        // immutably; both are dropped before any hook is mutated below.
        let mut plans = Vec::with_capacity(changes.len());
        let mut writes: Vec<(*mut u8, &[u8])> = Vec::with_capacity(changes.len());
        for &key in &changes {
            let hook = &hooks[&key];
            let (plan, bytes) = hook.transition(hook.pending() == Some(true));
            writes.push((plan.target as *mut u8, bytes));
            plans.push(plan);
        }

        // SAFETY: every detour was established ABI-compatible at create time, and
        // every thread is frozen for the writes. `patch_code` neither allocates
        // nor locks, so it is safe to run while threads are parked.
        let result = freeze::stop_the_world(&plans, || {
            let mut first_error = None;
            for &(target, bytes) in &writes {
                if let Err(e) = unsafe { memory::patch_code(target, bytes) } {
                    first_error.get_or_insert(e);
                }
            }
            first_error.map_or(Ok(()), Err)
        });

        drop(plans);
        drop(writes);
        result?;

        // Commit the new state and clear every pending flag.
        for &key in &changes {
            let hook = hooks.get_mut(&key).expect("change key is present");
            let want = hook.pending() == Some(true);
            hook.mark_applied(want);
        }
        for hook in hooks.values_mut() {
            hook.set_pending(None);
        }
        Ok(())
    }

    /// Removes the hook on `target`, restoring the original code and freeing its
    /// trampoline. Returns [`Error::NotFound`] if none exists.
    ///
    /// # Safety
    ///
    /// No other thread may execute the target's prologue while it is restored,
    /// and the trampoline pointer returned by [`create`](Registry::create) must
    /// no longer be used.
    pub unsafe fn remove(&self, target: *mut u8) -> Result<()> {
        // Dropping the removed hook restores the original bytes and unmaps the
        // trampoline.
        self.lock()
            .remove(&(target as usize))
            .ok_or(Error::NotFound)
            .map(drop)
    }

    /// Whether a hook is registered for `target`.
    pub fn is_installed(&self, target: *mut u8) -> bool {
        self.lock().contains_key(&(target as usize))
    }

    /// The number of registered hooks.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether the registry holds no hooks.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

static GLOBAL: LazyLock<Registry> = LazyLock::new(Registry::new);

/// Returns the process-wide registry.
pub fn global() -> &'static Registry {
    &GLOBAL
}
