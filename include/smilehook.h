/*
 * SmileHook — C API.
 *
 * Inline function hooking for Linux x86-64, in the spirit of MinHook. These
 * declarations match the `extern "C"` bridge in `src/ffi.rs`. Link the static
 * library produced by `cargo build --release` (target/release/libsmilehook.a)
 * into your shared object.
 *
 * Contract (mirrors the Rust crate's safety notes):
 *   - A detour MUST be ABI-compatible with the target function.
 *   - Call the original through the trampoline pointer returned by create.
 *   - Do NOT remove a hook while its detour may still be executing.
 *   - enable/disable/remove freeze every other thread (via SIGRTMIN+4) for the
 *     brief duration of the patch. Do not block that signal.
 */
#ifndef SMILEHOOK_H
#define SMILEHOOK_H

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes. 0 is success; negatives are errors (see sh_strerror). */
#define SH_OK                       0
#define SH_ERR_ALREADY_HOOKED      -1
#define SH_ERR_NOT_FOUND           -2
#define SH_ERR_SYMBOL_NOT_FOUND    -3
#define SH_ERR_PROLOGUE_TOO_SHORT  -4
#define SH_ERR_INVALID_INSTRUCTION -5
#define SH_ERR_RELOCATION          -6
#define SH_ERR_ALLOCATION_FAILED   -7
#define SH_ERR_PROTECTION_FAILED   -8
#define SH_ERR_FREEZE_TIMEOUT      -9
#define SH_ERR_NULL_ARG           -10
#define SH_ERR_OTHER             -100

/* Create a disabled hook over `target`, redirecting it to `detour`.
 * On success, *out_original receives the trampoline used to call the original.
 * The entry uses 5 bytes for a reachable detour or relay, otherwise 14 bytes.
 * Creating a hook patches no code and freezes no thread. */
int sh_create_hook(void *target, const void *detour, void **out_original);

/* Like sh_create_hook, but resolves `name` via dlsym(RTLD_DEFAULT, name). */
int sh_create_hook_by_symbol(const char *name, const void *detour,
                             void **out_original);

/* Install / restore a single hook (patches code; briefly freezes threads). */
int sh_enable_hook(void *target);
int sh_disable_hook(void *target);

/* Install / restore every registered hook. */
int sh_enable_all(void);
int sh_disable_all(void);

/* Remove a hook, restoring the code and freeing its trampoline. */
int sh_remove_hook(void *target);

/* Batch interface: queue changes, then apply them under one freeze (atomic). */
int sh_queue_enable(void *target);
int sh_queue_disable(void *target);
int sh_apply_queued(void);

/* Resolve a dynamic symbol. Pass NULL or a readable NUL-terminated string.
 * Returns NULL for a missing symbol or invalid UTF-8. */
void *sh_symbol(const char *name);

/* Static human-readable message for a status code (never NULL). */
const char *sh_strerror(int code);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* SMILEHOOK_H */
