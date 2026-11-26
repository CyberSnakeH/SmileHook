//! x86-64 prologue relocation and jump generation.

use iced_x86::{
    BlockEncoder, BlockEncoderOptions, Code, Decoder, DecoderError, DecoderOptions, FlowControl,
    Instruction, InstructionBlock,
};

use crate::error::{Error, Result};

/// Size of the absolute indirect jump used at a relay or a distant entry:
/// `FF 25 00 00 00 00` (`jmp qword ptr [rip + 0]`) followed by an 8-byte
/// absolute address. This form has no range limit, unlike a `E9 rel32` jump
/// (which is restricted to ±2 GiB).
pub(crate) const ABS_JUMP_SIZE: usize = 14;

/// Size of an x86 near jump with a signed 32-bit displacement.
pub(crate) const REL_JUMP_SIZE: usize = 5;

/// Maximum decoder lookahead for the prologue. Must be at
/// least `ABS_JUMP_SIZE` plus the longest possible x86 instruction (15 bytes).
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
    /// A CALL immediately precedes this boundary and can leave its address
    /// on a thread's stack while the callee is still running.
    pub(crate) follows_call: bool,
}

/// A relocated prologue, ready to be copied into a trampoline.
pub(crate) struct Relocation {
    /// Trampoline bytes: the relocated prologue followed by a jump back to the
    /// instruction after the stolen bytes.
    pub(crate) code: Vec<u8>,
    /// Length of the whole instructions covered by the entry patch.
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
/// `target` must point to the first byte of a readable function, including
/// any instruction or fall-through path that continues onto a second page.
pub(crate) unsafe fn relocate_prologue(
    target: *const u8,
    trampoline_ip: u64,
    patch_len: usize,
) -> Result<Relocation> {
    // A five-byte function may end immediately before an unmapped page.
    // Keep the decoder's initial lookahead inside the current code page.
    let page = crate::memory::page_size();
    let first_len = READ_WINDOW.min(page - target as usize % page);
    // SAFETY: target belongs to a readable page.
    let window = unsafe { std::slice::from_raw_parts(target, first_len) };

    // Decode whole instructions until we have covered the selected entry patch,
    // recording the original offset of each one.
    let mut decoder = Decoder::with_ip(64, window, target as u64, DecoderOptions::NONE);
    let mut instructions: Vec<Instruction> = Vec::new();
    let mut orig_offsets: Vec<u32> = Vec::new();
    let mut stolen_len = 0usize;
    while stolen_len < patch_len {
        orig_offsets.push(stolen_len as u32);
        let mut instruction = decoder.decode();
        if instruction.is_invalid()
            && decoder.last_error() == DecoderError::NoMoreBytes
            && first_len < READ_WINDOW
        {
            // A real instruction or fall-through continues across this page
            // boundary. Restart at the incomplete instruction, not at its tail.
            // SAFETY: the next page contains the continuation by contract.
            let rest = unsafe {
                std::slice::from_raw_parts(target.add(stolen_len), READ_WINDOW - stolen_len)
            };
            decoder = Decoder::with_ip(
                64,
                rest,
                target as u64 + stolen_len as u64,
                DecoderOptions::NONE,
            );
            instruction = decoder.decode();
        }
        if instruction.is_invalid() {
            return Err(Error::InvalidInstruction);
        }
        stolen_len += instruction.len();
        instructions.push(instruction);

        // If straight-line flow ends here but we still need more bytes, the
        // function is shorter than the jump. The remaining bytes belong to
        // padding or the next function; overwriting them would corrupt it, so
        // refuse rather than steal past the end of the function.
        if stolen_len < patch_len && ends_straight_line_flow(&instruction) {
            return Err(Error::PrologueTooShort);
        }
    }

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

    // A parked thread must be able to resume at every instruction boundary
    // in either direction, including at the final jump back. iced reports
    // u32::MAX for rewrites: a far CALL/JMP can still be one instruction, but
    // an expanded conditional branch has intermediate states with no original
    // equivalent. Reject it before publishing the trampoline.
    orig_offsets.push(stolen_len as u32);
    let mut boundaries = Vec::with_capacity(instructions.len());
    let mut decoder = Decoder::with_ip(
        64,
        &encoded.code_buffer,
        trampoline_ip,
        DecoderOptions::NONE,
    );
    let mut follows_call = false;
    for ((original, orig_offset), reported) in instructions
        .iter()
        .zip(orig_offsets)
        .zip(encoded.new_instruction_offsets)
    {
        let tramp_offset = decoder.position() as u32;
        let relocated = decoder.decode();
        let matches_offset = if reported == u32::MAX {
            matches!(
                (original.flow_control(), relocated.flow_control()),
                (FlowControl::Call, FlowControl::IndirectCall)
                    | (
                        FlowControl::UnconditionalBranch,
                        FlowControl::IndirectBranch
                    )
            )
        } else {
            reported == tramp_offset
        };
        if relocated.is_invalid() || !matches_offset {
            return Err(Error::Relocation(
                "relocated instruction has no unique execution boundary".into(),
            ));
        }
        boundaries.push(Boundary {
            orig_offset,
            tramp_offset,
            follows_call,
        });
        follows_call = matches!(
            original.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        );
    }
    Ok(Relocation {
        code: encoded.code_buffer,
        stolen_len,
        boundaries,
    })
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

/// Encodes `E9 rel32` when the destination is reachable from the *end* of
/// the instruction. Check the signed difference before narrowing it to 32 bits.
pub(crate) fn relative_jump(source: u64, destination: u64) -> Option<[u8; REL_JUMP_SIZE]> {
    let next_ip = i128::from(source) + REL_JUMP_SIZE as i128;
    let displacement = i32::try_from(i128::from(destination) - next_ip).ok()?;
    let mut jump = [0; REL_JUMP_SIZE];
    jump[0] = 0xe9;
    jump[1..].copy_from_slice(&displacement.to_le_bytes());
    Some(jump)
}

/// Builds the absolute indirect jump that redirects a target to `detour`.
pub(crate) fn absolute_jump(detour: u64) -> [u8; ABS_JUMP_SIZE] {
    let mut jump = [0u8; ABS_JUMP_SIZE];
    jump[0] = 0xFF;
    jump[1] = 0x25; // jmp qword ptr [rip + 0]; the disp32 (bytes 2..6) stays 0
    jump[6..14].copy_from_slice(&detour.to_le_bytes());
    jump
}

#[cfg(test)]
mod jump_tests {
    use super::*;

    #[test]
    fn a_far_conditional_branch_never_shifts_the_boundary_map() {
        // jnz +6 skips all three NOPs in the five-byte patch. A far
        // trampoline turns it into an inverted Jcc followed by an indirect JMP.
        let mut body = [0x90u8; READ_WINDOW];
        body[..2].copy_from_slice(&[0x75, 6]);
        body[8] = 0xc3;
        let source = body.as_ptr() as u64;
        let near =
            unsafe { relocate_prologue(body.as_ptr(), source + 4096, REL_JUMP_SIZE) }.unwrap();
        assert_eq!(near.boundaries.last().unwrap().orig_offset, 5);
        let far = unsafe { relocate_prologue(body.as_ptr(), source ^ (1 << 40), REL_JUMP_SIZE) };
        assert!(matches!(far, Err(Error::Relocation(_))));
    }

    #[test]
    fn displacement_is_signed_and_relative_to_the_next_instruction() {
        let source = 0x1_0000_0000;
        let next = source + REL_JUMP_SIZE as u64;
        for displacement in [i32::MIN, -1, 0, 1, i32::MAX] {
            let destination = next.wrapping_add_signed(i64::from(displacement));
            let encoded = relative_jump(source, destination).unwrap();
            assert_eq!(encoded[0], 0xe9);
            assert_eq!(encoded[1..], displacement.to_le_bytes());
        }
        assert!(relative_jump(source, next - (1 << 31) - 1).is_none());
        assert!(relative_jump(source, next + (1 << 31)).is_none());
    }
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
        "memcpy",
        "memmove",
        "memset",
        "memchr",
        "memrchr",
        "memcmp",
        "mempcpy",
        "strlen",
        "strnlen",
        "strchr",
        "strrchr",
        "strchrnul",
        "strcmp",
        "strncmp",
        "strcasecmp",
        "strncasecmp",
        "strcpy",
        "strncpy",
        "stpcpy",
        "strcat",
        "strncat",
        "strstr",
        "strspn",
        "strcspn",
        "strpbrk",
        "strtok",
        "strdup",
        "strndup",
        "strsep",
        "strcoll",
        "strxfrm",
        "rawmemchr",
        "wcslen",
        "wcscmp",
        "malloc",
        "calloc",
        "realloc",
        "free",
        "posix_memalign",
        "aligned_alloc",
        "printf",
        "fprintf",
        "snprintf",
        "vsnprintf",
        "sprintf",
        "sscanf",
        "scanf",
        "puts",
        "fputs",
        "fwrite",
        "fread",
        "fopen",
        "fclose",
        "fseek",
        "ftell",
        "atoi",
        "atol",
        "atoll",
        "strtol",
        "strtoul",
        "strtoll",
        "strtod",
        "strtof",
        "qsort",
        "bsearch",
        "abort",
        "getenv",
        "setenv",
        "rand",
        "random",
        "srand",
        "abs",
        "labs",
        "llabs",
        "div",
        "ldiv",
        "isalpha",
        "isdigit",
        "isalnum",
        "isspace",
        "isupper",
        "islower",
        "toupper",
        "tolower",
        "isprint",
        "ispunct",
        "iscntrl",
        "isxdigit",
        "time",
        "gmtime",
        "localtime",
        "mktime",
        "strftime",
        "gettimeofday",
        "clock_gettime",
        "nanosleep",
        "difftime",
        "open",
        "close",
        "read",
        "write",
        "lseek",
        "stat",
        "fstat",
        "access",
        "pthread_mutex_lock",
        "pthread_mutex_unlock",
        "pthread_mutex_init",
        "pthread_cond_wait",
        "pthread_cond_signal",
        "pthread_create",
        "pthread_self",
        "pthread_equal",
        "sem_post",
        "sem_wait",
        "sin",
        "cos",
        "tan",
        "exp",
        "log",
        "log2",
        "log10",
        "pow",
        "sqrt",
        "cbrt",
        "floor",
        "ceil",
        "round",
        "trunc",
        "fabs",
        "fmod",
        "atan",
        "atan2",
        "getpid",
        "getppid",
        "getuid",
        "geteuid",
        "getgid",
        "fork",
        "kill",
        "signal",
        "sigaction",
        "sigemptyset",
        "raise",
        "dlopen",
        "dlsym",
        "dlclose",
        "tolower_l",
        "__errno_location",
        "strerror",
        "perror",
    ];

    /// Asserts that `reloc` is structurally and semantically sound for a prologue
    /// at `target`, relocated to `tramp_ip`.
    fn check_sound(reloc: &Relocation, target: u64, tramp_ip: u64, patch_len: usize) {
        let boundaries = &reloc.boundaries;
        assert!(
            reloc.stolen_len >= patch_len,
            "entry patch exceeds relocated code"
        );
        assert!(
            boundaries.len() >= 2,
            "expected stolen instructions plus a jump-back"
        );
        let stolen_count = boundaries.len() - 1;

        // Original-offset invariants: starts at 0, strictly increasing, last is
        // the return point at `stolen_len`.
        assert_eq!(boundaries[0].orig_offset, 0);
        for pair in boundaries.windows(2) {
            assert!(
                pair[0].orig_offset < pair[1].orig_offset,
                "orig offsets not increasing"
            );
        }
        assert_eq!(
            boundaries[stolen_count].orig_offset as usize,
            reloc.stolen_len
        );

        // Trampoline-offset invariants: never the `u32::MAX` sentinel iced
        // reports for rewritten branches, strictly increasing, and in bounds.
        for pair in boundaries.windows(2) {
            assert_ne!(
                pair[0].tramp_offset,
                u32::MAX,
                "boundary kept iced's u32::MAX"
            );
            assert!(
                pair[0].tramp_offset < pair[1].tramp_offset,
                "tramp offsets not increasing"
            );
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
        // SAFETY: relocation already decoded these whole instructions.
        let window = unsafe { std::slice::from_raw_parts(target as *const u8, reloc.stolen_len) };
        let mut odec = Decoder::with_ip(64, window, target, DecoderOptions::NONE);
        for i in 0..stolen_count {
            let oins = odec.decode();
            if oins.flow_control() == FlowControl::Next && !oins.is_ip_rel_memory_operand() {
                let o0 = boundaries[i].orig_offset as usize;
                let original = &window[o0..o0 + oins.len()];
                let r0 = boundaries[i].tramp_offset as usize;
                let r1 = boundaries[i + 1].tramp_offset as usize;
                assert_eq!(
                    original,
                    &reloc.code[r0..r1],
                    "plain instruction {i} changed"
                );
            }
        }
    }

    #[test]
    fn relocation_is_sound_over_libc_corpus() {
        let scratch = ExecBuffer::new(4096).expect("scratch trampoline page");
        let tramp_ip = scratch.as_ptr() as u64;

        for patch_len in [REL_JUMP_SIZE, ABS_JUMP_SIZE] {
            check_corpus(tramp_ip, patch_len);
        }
    }

    fn check_corpus(tramp_ip: u64, patch_len: usize) {
        let mut resolved = 0usize;
        let mut relocated = 0usize;
        let mut too_short = 0usize;
        let mut other_err = 0usize;

        for &name in SYMBOLS {
            let Ok(addr) = symbol_address(name) else {
                continue;
            };
            resolved += 1;
            // SAFETY: `addr` is a real function; relocation only reads its bytes
            // and builds a trampoline — it never patches the live function.
            match unsafe { relocate_prologue(addr, tramp_ip, patch_len) } {
                Ok(reloc) => {
                    check_sound(&reloc, addr as u64, tramp_ip, patch_len);
                    relocated += 1;
                }
                Err(Error::PrologueTooShort) => too_short += 1,
                Err(_) => other_err += 1,
            }
        }

        eprintln!(
            "[corpus] patch_len={patch_len} resolved={resolved} relocated_ok={relocated} too_short={too_short} other_err={other_err}",
        );
        // The corpus must actually exercise the relocator on many real prologues.
        assert!(
            resolved >= 40,
            "too few corpus symbols resolved ({resolved})"
        );
        assert!(
            relocated >= 20,
            "too few prologues relocated soundly ({relocated})"
        );
    }
}
