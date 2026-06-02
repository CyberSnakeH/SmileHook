//! Dynamic symbol resolution.

use std::ffi::CString;

use crate::error::{Error, Result};

/// Resolves a dynamic symbol to its address using the default search order
/// (`dlsym(RTLD_DEFAULT, name)`).
///
/// Returns [`Error::SymbolNotFound`] if the symbol does not exist or the name
/// contains an interior NUL byte. Note that, for an executable, only symbols
/// exported to the dynamic symbol table are visible — shared-library functions
/// (such as libc's) resolve as expected.
pub fn symbol_address(name: &str) -> Result<*mut u8> {
    let c_name = CString::new(name).map_err(|_| Error::SymbolNotFound)?;
    // SAFETY: `dlsym` with `RTLD_DEFAULT` and a valid C string is sound.
    let address = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c_name.as_ptr()) };
    if address.is_null() {
        Err(Error::SymbolNotFound)
    } else {
        Ok(address.cast::<u8>())
    }
}
