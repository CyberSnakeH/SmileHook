//! Architecture-specific instruction decoding and code generation.
//!
//! SmileHook currently supports the x86-64 architecture only.

#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86_64")]
pub(crate) use x86_64::{Boundary, absolute_jump, relative_jump, relocate_prologue};

#[cfg(not(target_arch = "x86_64"))]
compile_error!("SmileHook currently supports the x86-64 architecture only");
