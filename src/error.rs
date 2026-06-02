//! Error and result types.

use std::fmt;

/// A specialized [`Result`](std::result::Result) for SmileHook operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors that can occur while creating or managing a hook.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The target's prologue contained an instruction that could not be decoded.
    InvalidInstruction,
    /// The function's straight-line prologue is shorter than the jump that would
    /// overwrite it (it ends in a `ret`/`jmp`/padding before enough bytes are
    /// available), so hooking it would corrupt adjacent code. The target cannot
    /// be hooked with an inline jump.
    PrologueTooShort,
    /// The stolen prologue could not be relocated into the trampoline.
    Relocation(String),
    /// Allocating executable memory for the trampoline failed.
    AllocationFailed,
    /// Changing the memory protection of the target page failed.
    ProtectionFailed,
    /// A hook is already installed on this target address.
    AlreadyHooked,
    /// No hook is installed on this target address.
    NotFound,
    /// Not all threads could be frozen within the timeout. A thread may have
    /// the freeze signal blocked; the operation was aborted without patching.
    FreezeTimeout,
    /// A dynamic symbol could not be resolved.
    SymbolNotFound,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidInstruction => f.write_str("invalid instruction in target prologue"),
            Error::PrologueTooShort => {
                f.write_str("function prologue is too short to hook with an inline jump")
            }
            Error::Relocation(why) => write!(f, "failed to relocate prologue: {why}"),
            Error::AllocationFailed => f.write_str("failed to allocate executable memory"),
            Error::ProtectionFailed => f.write_str("failed to change page protection"),
            Error::AlreadyHooked => f.write_str("target is already hooked"),
            Error::NotFound => f.write_str("no hook installed on target"),
            Error::FreezeTimeout => f.write_str("timed out freezing threads for patching"),
            Error::SymbolNotFound => f.write_str("dynamic symbol not found"),
        }
    }
}

impl std::error::Error for Error {}
