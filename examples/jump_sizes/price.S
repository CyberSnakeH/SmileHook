# Linux x86-64, System V ABI. The three entry layouts are assembled side by side.
.intel_syntax noprefix
.text

.macro unit_price
    mov eax, 20             # 5 bytes
.endm

.macro compute_total
    imul eax, edi           # 3 bytes: multiply by quantity
    add eax, 5              # 3 bytes: shipping, in euros
    imul eax, eax, 100      # 3 bytes: convert to cents
.endm

.globl price_original
price_original:
    unit_price
    compute_total
    ret

.globl price_entry_5
price_entry_5:
    # Force the 5-byte encoding even though this demo's relay is close enough
    # for the assembler to choose a 2-byte jump.
    .byte 0xe9
    .long relay_5 - (. + 4)
resume_5:
    compute_total
    ret

relay_5:
    jmp QWORD PTR [rip + 0]
    .quad discount_5

trampoline_5:
    unit_price
    jmp resume_5

.globl price_entry_14
price_entry_14:
    jmp QWORD PTR [rip + 0] # 6 bytes
    .quad discount_14       # 8 bytes
resume_14:
    ret

trampoline_14:
    unit_price
    compute_total
    jmp resume_14

# Both detours call the original through their trampoline and subtract one euro.
.macro discount name, trampoline
\name:
    sub rsp, 8
    call \trampoline
    add rsp, 8
    sub eax, 100
    ret
.endm

discount discount_5, trampoline_5
discount discount_14, trampoline_14

.section .note.GNU-stack,"",@progbits
