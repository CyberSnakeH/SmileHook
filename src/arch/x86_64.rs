//! x86-64 prologue relocation and jump generation.

use iced_x86::{
    BlockEncoder, BlockEncoderOptions, Code, Decoder, DecoderOptions, FlowControl, Instruction,
    InstructionBlock,
};

use crate::error::{Error, Result};

/// Size of the absolute indirect jump written over a target prologue:
/// `FF 25 00 00 00 00` (`jmp qword ptr [rip + 0]`) followed by an 8-byte
/// absolute address. This form has no range limit, unlike a `E9 rel32` jump
/// (which is restricted to ±2 GiB).
pub(crate) const JUMP_SIZE: usize = 14;

/// Number of bytes read from the target while decoding its prologue. Must be at
/// least `JUMP_SIZE` plus the longest possible x86 instruction (15 bytes).
const READ_WINDOW: usize = 32;

/// Maps an instruction boundary in the original prologue to the corresponding
/// boundary in the relocated trampoline. Used to fix up a thread's instruction
/// pointer when it is frozen inside the patched region (see `freeze`).
#[derive(Clone, Copy)]
pub(crate) struct Boundary {
    /// Offset of the instruction from the start of the target.
    pub(crate) orig_offset: u32,
    /// Offset of the relocated instruction from the start of the trampoline.
    pub(crate) tramp_offset: u32,
}

/// A relocated prologue, ready to be copied into a trampoline.
pub(crate) struct Relocation {
    /// Trampoline bytes: the relocated prologue followed by a jump back to the
    /// instruction after the stolen bytes.
    pub(crate) code: Vec<u8>,
    /// Number of original bytes the installed jump will overwrite.
    pub(crate) stolen_len: usize,
    /// Boundary map for instruction-pointer fix-ups, one entry per stolen
    /// instruction plus a final entry for the jump-back (the return point).
    pub(crate) boundaries: Vec<Boundary>,
}

/// Decodes the prologue of `target`, relocating it to execute from
/// `trampoline_ip`, and appends a jump back into the original function.
///
/// # Safety
///
/// `target` must point to the first byte of a function whose machine code is
/// readable for at least `READ_WINDOW` bytes.
pub(crate) unsafe fn relocate_prologue(
    target: *const u8,
    trampoline_ip: u64,
) -> Result<Relocation> {
    // SAFETY: per the contract, `target` is readable for `READ_WINDOW` bytes.
    let window = unsafe { std::slice::from_raw_parts(target, READ_WINDOW) };

    // Decode whole instructions until we have stolen at least `JUMP_SIZE` bytes,
    // recording the original offset of each one.
    let mut decoder = Decoder::with_ip(64, window, target as u64, DecoderOptions::NONE);
    let mut instructions: Vec<Instruction> = Vec::new();
    let mut orig_offsets: Vec<u32> = Vec::new();
    let mut stolen_len = 0usize;
    while stolen_len < JUMP_SIZE {
        orig_offsets.push(stolen_len as u32);
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return Err(Error::InvalidInstruction);
        }
        stolen_len += instruction.len();
        instructions.push(instruction);

        // If straight-line flow ends here but we still need more bytes, the
        // function is shorter than the jump. The remaining bytes belong to
        // padding or the next function; overwriting them would corrupt it, so
        // refuse rather than steal past the end of the function.
        if stolen_len < JUMP_SIZE && ends_straight_line_flow(&instruction) {
            return Err(Error::PrologueTooShort);
        }
    }
    let stolen_count = instructions.len();

    // Append the jump back as a real instruction of the block. This is crucial:
    // if we instead concatenated its bytes after encoding, they would land
    // behind the out-of-line data the encoder emits for relocated branches
    // (8-byte absolute addresses, `int3` padding) and execution would fall into
    // that padding. As part of the block, the encoder orders it correctly and
    // converts it to an indirect jump when the target is out of rel32 range.
    let return_address = target as u64 + stolen_len as u64;
    let jump_back = Instruction::with_branch(Code::Jmp_rel32_64, return_address)
        .map_err(|e| Error::Relocation(e.to_string()))?;
    instructions.push(jump_back);

    // Re-encode the block at the trampoline address, asking for the new offset
    // of each instruction so we can build the boundary map. The encoder fixes up
    // RIP-relative operands and branch displacements along the way.
    let block = InstructionBlock::new(&instructions, trampoline_ip);
    let encoded = BlockEncoder::encode(
        64,
        block,
        BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
    )
    .map_err(|e| Error::Relocation(e.to_string()))?;

    // Build the boundary map. iced reports `u32::MAX` as the "new offset" of any
    // instruction it rewrites to a different form (e.g. a relative `call rel32`
    // becoming an indirect `call [rip+disp]`), even though the rewritten bytes
    // sit contiguously in the output. Relying on those offsets would remap a
    // frozen thread to a bogus address. Instead, decode the freshly encoded
    // trampoline: BlockEncoder emits the instructions in input order, contiguous
    // and ahead of any out-of-line data, so the IP of each decoded instruction is
    // its true offset.
    let tramp_offsets = decode_offsets(&encoded.code_buffer, trampoline_ip, stolen_count + 1)?;

    let mut boundaries = Vec::with_capacity(stolen_count + 1);
    for i in 0..stolen_count {
        boundaries.push(Boundary {
            orig_offset: orig_offsets[i],
            tramp_offset: tramp_offsets[i],
        });
    }
    // Final boundary: the return point (the byte just past the stolen region)
    // maps to the jump-back instruction in the trampoline.
    boundaries.push(Boundary {
        orig_offset: stolen_len as u32,
        tramp_offset: tramp_offsets[stolen_count],
    });

    Ok(Relocation { code: encoded.code_buffer, stolen_len, boundaries })
}

/// Decodes the first `count` instructions of `code` and returns their offsets
/// from the start of the buffer. Used to recover the true, contiguous offsets of
/// relocated instructions, which `BlockEncoder` does not always report.
fn decode_offsets(code: &[u8], ip: u64, count: usize) -> Result<Vec<u32>> {
    let mut decoder = Decoder::with_ip(64, code, ip, DecoderOptions::NONE);
    let mut offsets = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = (decoder.ip() - ip) as u32;
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return Err(Error::Relocation(
                "trampoline decoded to an invalid instruction".into(),
            ));
        }
        offsets.push(offset);
    }
    Ok(offsets)
}

/// Whether `instruction` ends straight-line execution, so the bytes that follow
/// it are not guaranteed to be part of the same function. A `call` and a
/// conditional branch fall through to the next instruction and so do not count.
fn ends_straight_line_flow(instruction: &Instruction) -> bool {
    matches!(
        instruction.flow_control(),
        FlowControl::Return
            | FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch
            | FlowControl::Interrupt
            | FlowControl::Exception
    )
}

/// Builds the absolute indirect jump that redirects a target to `detour`.
pub(crate) fn absolute_jump(detour: u64) -> [u8; JUMP_SIZE] {
    let mut jump = [0u8; JUMP_SIZE];
    jump[0] = 0xFF;
    jump[1] = 0x25; // jmp qword ptr [rip + 0]; the disp32 (bytes 2..6) stays 0
    jump[6..14].copy_from_slice(&detour.to_le_bytes());
    jump
}

#[cfg(test)]
mod corpus {
    //! Relocation soundness over a large corpus of *real* libc/pthread function
    //! prologues. For every resolvable symbol, `relocate_prologue` must either
    //! produce a structurally and semantically sound relocation or fail cleanly —
    //! never panic, never emit a malformed boundary map (this is what would have
    //! caught the `u32::MAX` boundary bug), and never silently steal past a short
    //! function (that now yields `PrologueTooShort`).

    use super::*;
    use crate::memory::ExecBuffer;
    use crate::symbol::symbol_address;

    /// A broad spread of glibc/pthread exports: vectorized string/memory ops,
    /// stdio, stdlib, ctype, time, math wrappers, threading. The set spans many
    /// prologue shapes (endbr64, SSE/AVX setup, frame builds, leaf wrappers).
    const SYMBOLS: &[&str] = &[
        "memcpy", "memmove", "memset", "memchr", "memrchr", "memcmp", "mempcpy",
        "strlen", "strnlen", "strchr", "strrchr", "strchrnul", "strcmp", "strncmp",
        "strcasecmp", "strncasecmp", "strcpy", "strncpy", "stpcpy", "strcat",
        "strncat", "strstr", "strspn", "strcspn", "strpbrk", "strtok", "strdup",
        "strndup", "strsep", "strcoll", "strxfrm", "rawmemchr", "wcslen", "wcscmp",
        "malloc", "calloc", "realloc", "free", "posix_memalign", "aligned_alloc",
        "printf", "fprintf", "snprintf", "vsnprintf", "sprintf", "sscanf", "scanf",
        "puts", "fputs", "fwrite", "fread", "fopen", "fclose", "fseek", "ftell",
        "atoi", "atol", "atoll", "strtol", "strtoul", "strtoll", "strtod", "strtof",
        "qsort", "bsearch", "abort", "getenv", "setenv", "rand", "random", "srand",
        "abs", "labs", "llabs", "div", "ldiv",
        "isalpha", "isdigit", "isalnum", "isspace", "isupper", "islower", "toupper",
        "tolower", "isprint", "ispunct", "iscntrl", "isxdigit",
        "time", "gmtime", "localtime", "mktime", "strftime", "gettimeofday",
        "clock_gettime", "nanosleep", "difftime",
        "open", "close", "read", "write", "lseek", "stat", "fstat", "access",
        "pthread_mutex_lock", "pthread_mutex_unlock", "pthread_mutex_init",
        "pthread_cond_wait", "pthread_cond_signal", "pthread_create",
        "pthread_self", "pthread_equal", "sem_post", "sem_wait",
        "sin", "cos", "tan", "exp", "log", "log2", "log10", "pow", "sqrt", "cbrt",
        "floor", "ceil", "round", "trunc", "fabs", "fmod", "atan", "atan2",
        "getpid", "getppid", "getuid", "geteuid", "getgid", "fork", "kill",
        "signal", "sigaction", "sigemptyset", "raise", "dlopen", "dlsym", "dlclose",
        "tolower_l", "__errno_location", "strerror", "perror",
    ];

    /// Asserts that `reloc` is structurally and semantically sound for a prologue
    /// at `target`, relocated to `tramp_ip`.
    fn check_sound(reloc: &Relocation, target: u64, tramp_ip: u64) {
        let boundaries = &reloc.boundaries;
        assert!(reloc.stolen_len >= JUMP_SIZE, "stole fewer than JUMP_SIZE bytes");
        assert!(boundaries.len() >= 2, "expected stolen instructions plus a jump-back");
        let stolen_count = boundaries.len() - 1;

        // Original-offset invariants: starts at 0, strictly increasing, last is
        // the return point at `stolen_len`.
        assert_eq!(boundaries[0].orig_offset, 0);
        for pair in boundaries.windows(2) {
            assert!(pair[0].orig_offset < pair[1].orig_offset, "orig offsets not increasing");
        }
        assert_eq!(boundaries[stolen_count].orig_offset as usize, reloc.stolen_len);

        // Trampoline-offset invariants: never the `u32::MAX` sentinel iced
        // reports for rewritten branches, strictly increasing, and in bounds.
        for pair in boundaries.windows(2) {
            assert_ne!(pair[0].tramp_offset, u32::MAX, "boundary kept iced's u32::MAX");
            assert!(pair[0].tramp_offset < pair[1].tramp_offset, "tramp offsets not increasing");
        }
        assert_ne!(boundaries[stolen_count].tramp_offset, u32::MAX);
        assert!((boundaries[stolen_count].tramp_offset as usize) < reloc.code.len());

        // The trampoline decodes to exactly one instruction per boundary, each at
        // its recorded offset, none invalid, and the last is the jump-back.
        let mut dec = Decoder::with_ip(64, &reloc.code, tramp_ip, DecoderOptions::NONE);
        for (i, b) in boundaries.iter().enumerate() {
            assert_eq!(
                (dec.ip() - tramp_ip) as u32,
                b.tramp_offset,
                "trampoline instruction {i} not at its boundary offset",
            );
            let ins = dec.decode();
            assert!(!ins.is_invalid(), "trampoline instruction {i} is invalid");
            if i == stolen_count {
                assert!(
                    matches!(
                        ins.flow_control(),
                        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
                    ),
                    "jump-back is not a branch",
                );
            }
        }

        // Plain (non-branch, non-RIP-relative) instructions must be relocated
        // byte-for-byte; only branches and RIP-relative operands get rewritten.
        // SAFETY: the target is a real function, readable for READ_WINDOW bytes.
        let window = unsafe { std::slice::from_raw_parts(target as *const u8, READ_WINDOW) };
        let mut odec = Decoder::with_ip(64, window, target, DecoderOptions::NONE);
        for i in 0..stolen_count {
            let oins = odec.decode();
            if oins.flow_control() == FlowControl::Next && !oins.is_ip_rel_memory_operand() {
                let o0 = boundaries[i].orig_offset as usize;
                let original = &window[o0..o0 + oins.len()];
                let r0 = boundaries[i].tramp_offset as usize;
                let r1 = boundaries[i + 1].tramp_offset as usize;
                assert_eq!(original, &reloc.code[r0..r1], "plain instruction {i} changed");
            }
        }
    }

    #[test]
    fn relocation_is_sound_over_libc_corpus() {
        let scratch = ExecBuffer::new(4096).expect("scratch trampoline page");
        let tramp_ip = scratch.as_ptr() as u64;

        let mut resolved = 0usize;
        let mut relocated = 0usize;
        let mut too_short = 0usize;
        let mut other_err = 0usize;

        for &name in SYMBOLS {
            let Ok(addr) = symbol_address(name) else { continue };
            resolved += 1;
            // SAFETY: `addr` is a real function; relocation only reads its bytes
            // and builds a trampoline — it never patches the live function.
            match unsafe { relocate_prologue(addr, tramp_ip) } {
                Ok(reloc) => {
                    check_sound(&reloc, addr as u64, tramp_ip);
                    relocated += 1;
                }
                Err(Error::PrologueTooShort) => too_short += 1,
                Err(_) => other_err += 1,
            }
        }

        eprintln!(
            "[corpus] resolved={resolved} relocated_ok={relocated} too_short={too_short} other_err={other_err}",
        );
        // The corpus must actually exercise the relocator on many real prologues.
        assert!(resolved >= 40, "too few corpus symbols resolved ({resolved})");
        assert!(relocated >= 20, "too few prologues relocated soundly ({relocated})");
    }
}
