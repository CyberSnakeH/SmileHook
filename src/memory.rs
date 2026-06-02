//! Low-level memory primitives: executable allocation and code patching.

use std::ptr;

use libc::c_void;

use crate::error::{Error, Result};

/// Returns the system page size in bytes.
fn page_size() -> usize {
    // SAFETY: `sysconf` with `_SC_PAGESIZE` has no preconditions.
    let value = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    // Fall back to a conventional 4 KiB page if the query fails.
    value.max(4096) as usize
}

/// A page-aligned region of readable, writable, and executable memory used to
/// hold trampoline code. The mapping is released with `munmap` on drop.
pub(crate) struct ExecBuffer {
    ptr: *mut u8,
    len: usize,
}

impl ExecBuffer {
    /// Allocates at least `len` bytes of `RWX` memory, rounded up to a page.
    pub(crate) fn new(len: usize) -> Result<Self> {
        let page = page_size();
        let len = len.div_ceil(page) * page;

        // SAFETY: an anonymous, private mapping with a null address hint has no
        // preconditions; the result is validated against `MAP_FAILED` below.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };

        if ptr == libc::MAP_FAILED {
            return Err(Error::AllocationFailed);
        }

        Ok(ExecBuffer { ptr: ptr.cast(), len })
    }

    /// Returns a pointer to the start of the region.
    pub(crate) fn as_ptr(&self) -> *const u8 {
        self.ptr
    }

    /// Copies `bytes` into the region, starting at offset zero.
    pub(crate) fn fill(&self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > self.len {
            return Err(Error::Relocation("trampoline exceeds allocated page".into()));
        }
        // SAFETY: `self.ptr` owns `self.len` writable bytes, the length is
        // checked above, and source and destination cannot overlap (the source
        // is a freshly encoded `Vec`, the destination an anonymous mapping).
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), self.ptr, bytes.len()) };
        Ok(())
    }
}

impl Drop for ExecBuffer {
    fn drop(&mut self) {
        // SAFETY: `self.ptr`/`self.len` describe a live mapping returned by
        // `mmap` that is unmapped exactly once.
        unsafe { libc::munmap(self.ptr.cast(), self.len) };
    }
}

// SAFETY: an `ExecBuffer` owns a plain mapping with no thread-affinity; its
// address is valid process-wide, so ownership may move between threads.
unsafe impl Send for ExecBuffer {}

/// Overwrites the executable code at `addr` with `bytes`.
///
/// The affected page(s) are made writable for the duration of the copy and
/// restored to read+execute afterwards.
///
/// # Safety
///
/// `addr..addr + bytes.len()` must lie within a mapped code region that is safe
/// to modify, and no other thread may execute those bytes concurrently.
pub(crate) unsafe fn patch_code(addr: *mut u8, bytes: &[u8]) -> Result<()> {
    let page = page_size();
    let start = addr as usize;
    let page_start = start & !(page - 1);
    let span = (start - page_start) + bytes.len();

    // SAFETY: `page_start` is page-aligned and `span` spans the target bytes.
    let made_writable = unsafe {
        libc::mprotect(
            page_start as *mut c_void,
            span,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
        )
    };
    if made_writable != 0 {
        return Err(Error::ProtectionFailed);
    }

    // SAFETY: the page is now writable and `addr` is valid for `bytes.len()`
    // bytes; the buffers do not overlap.
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), addr, bytes.len()) };

    // Restore read+execute. On x86 the instruction cache is coherent with data
    // writes on the same core, so no explicit flush is required.
    // SAFETY: same page range as the call above.
    unsafe {
        libc::mprotect(
            page_start as *mut c_void,
            span,
            libc::PROT_READ | libc::PROT_EXEC,
        )
    };

    Ok(())
}
