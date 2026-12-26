//! Fault-provoking smoke-test binary (Phase 9.4).
//!
//! A userspace fault cannot be provoked from kernel code: the suite runs on task 0, in
//! ring 0. Each provocation therefore needs a program, and this is all of them in one ELF.
//! `argv[1]` names the one to perform.
//!
//! | `argv[1]`        | what it does                         | amd64      | aarch64 `ESR.EC` |
//! |------------------|--------------------------------------|------------|------------------|
//! | `exit`           | plain `exit(42)`, no fault           | -          | -                |
//! | `store-unmapped` | store to [`UNMAPPED_VADDR`]          | `#PF` (14) | `0x24`           |
//! | `read-kernel`    | load from [`KERNEL_VADDR`]           | `#PF` (14) | `0x24`           |
//! | `write-text`     | store over its own first instruction | `#PF` (14) | `0x24`           |
//! | `exec-stack`     | call into its own (NX) stack         | `#PF` (14) | `0x20`           |
//! | `undefined`      | `ud2` / `udf`                        | `#UD` (6)  | `0x00`           |
//! | `privileged`     | mask interrupts: `cli` / `msr daifset` | `#GP` (13) | `0x18`         |
//!
//! # Reporting without a result page
//!
//! The other smoke binaries write to a page the kernel maps for them. This one reports only
//! through how it ends, which is what an ordinary container does and what `docker ps` shows:
//!
//! * A provocation that works never returns. The kernel kills the task, and the evidence is
//!   the kernel's own fault record.
//! * A provocation that does **not** fault falls through to `exit_group(65)`. So an inert
//!   provocation ends the process with a code of its own and no fault record, and cannot be
//!   mistaken for a recovered fault.
//! * A missing or unknown mode is `exit_group(64)`, so a typo in a test is not mistaken
//!   for either.
//!
//! # Every mode exists on both architectures, on purpose
//!
//! The mode names are matched by one architecture-neutral function, [`select_mode`], so the
//! two builds cannot accept different lists. Integer divide-by-zero and the breakpoint
//! instruction are left out for the same reason: aarch64's `udiv` returns 0 instead of
//! trapping, and the amd64 kernel resumes after an `int3` while aarch64 kills on a `brk`.
//!
//! # Why `privileged` masks interrupts
//!
//! It is the same request on both architectures, and one a hostile program would really
//! want granted. On aarch64 it also has to be an instruction that is *trapped* rather than
//! merely undefined at EL0, since only the first is reported as `EC 0x18`.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

/// The Linux syscall numbers for the architecture being built, included from the kernel's
/// own table so that this payload cannot disagree with the kernel that dispatches it.
#[cfg(target_arch = "x86_64")]
#[path = "../../../kernel/src/linux/nr/x86_64.rs"]
#[allow(dead_code)]
mod nr;

/// The Linux syscall numbers for the architecture being built, included from the kernel's
/// own table so that this payload cannot disagree with the kernel that dispatches it.
#[cfg(target_arch = "aarch64")]
#[path = "../../../kernel/src/linux/nr/aarch64.rs"]
#[allow(dead_code)]
mod nr;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Status of the `exit` mode. Not 0, which is what a status nobody recorded could be
/// confused with. Must match the kernel test.
const EXIT_MODE_STATUS: u64 = 42;
/// Status when `argv[1]` is missing or names no mode.
const UNKNOWN_MODE_STATUS: u64 = 64;
/// Status when a provocation ran and nothing faulted.
const NO_FAULT_STATUS: u64 = 65;

/// Where `store-unmapped` writes. Nothing maps it: the image is at 2 MiB, the test result
/// page at 96 MiB and the stack near the top of the user half. Not 0, so that the address
/// in the fault record identifies this store rather than any null dereference.
const UNMAPPED_VADDR: u64 = 0x0DEA_D000;
/// Where `read-kernel` reads: the kernel's link base, the same on both architectures.
const KERNEL_VADDR: u64 = 0xFFFF_FFFF_8000_0000;

// Mode ids, shared by `select_mode` and the two assembly dispatchers. 0 is "no such mode".
const MODE_EXIT: u64 = 1;
const MODE_STORE_UNMAPPED: u64 = 2;
const MODE_READ_KERNEL: u64 = 3;
const MODE_WRITE_TEXT: u64 = 4;
const MODE_EXEC_STACK: u64 = 5;
const MODE_UNDEFINED: u64 = 6;
const MODE_PRIVILEGED: u64 = 7;

/// Every mode name, NUL-terminated as `argv` strings are, with its id.
static MODES: [(&[u8], u64); 7] = [
    (b"exit\0", MODE_EXIT),
    (b"store-unmapped\0", MODE_STORE_UNMAPPED),
    (b"read-kernel\0", MODE_READ_KERNEL),
    (b"write-text\0", MODE_WRITE_TEXT),
    (b"exec-stack\0", MODE_EXEC_STACK),
    (b"undefined\0", MODE_UNDEFINED),
    (b"privileged\0", MODE_PRIVILEGED),
];

/// Map `argv[1]` to a mode id, or 0 if it is missing or unknown.
///
/// Called from `_start` with the initial stack pointer, where the kernel's loader puts
/// `argc`, then `argv[0]`, `argv[1]` and so on.
///
/// The names are compared byte by byte rather than as slices: slice equality calls
/// `memcmp`, which this crate does not link.
///
/// # Safety
///
/// `sp` must be the stack pointer the kernel entered `_start` with.
#[no_mangle]
unsafe extern "C" fn select_mode(sp: *const u64) -> u64 {
    // SAFETY: the loader lays out `argc` at `sp`, followed by `argc` argument pointers.
    if unsafe { *sp } < 2 {
        return 0;
    }
    // SAFETY: `argc >= 2`, so `argv[1]` is present.
    let arg = unsafe { *sp.add(2) } as *const u8;
    'modes: for (name, id) in &MODES {
        for (i, byte) in name.iter().enumerate() {
            // SAFETY: `arg` is NUL-terminated. The first mismatch ends the comparison, and
            // `name`'s only NUL is its last byte, so this never reads past `arg`'s own.
            if unsafe { *arg.add(i) } != *byte {
                continue 'modes;
            }
        }
        return *id;
    }
    0
}

// x86_64. The dispatcher leaves the mode id in `rax`; each provocation, if it survives,
// falls into label 90, which reports that nothing faulted.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".global _start",
    ".section .text._start,\"ax\"",
    "_start:",
    "    mov  rdi, rsp",
    "    call {select}",             // rsp is 16-byte aligned here, as the ABI requires
    "    cmp  rax, {m_exit}",
    "    je   10f",
    "    cmp  rax, {m_store}",
    "    je   20f",
    "    cmp  rax, {m_read}",
    "    je   30f",
    "    cmp  rax, {m_text}",
    "    je   40f",
    "    cmp  rax, {m_stack}",
    "    je   50f",
    "    cmp  rax, {m_undef}",
    "    je   60f",
    "    cmp  rax, {m_priv}",
    "    je   70f",
    "    mov  edi, {st_unknown}",
    "    jmp  91f",

    // ---- exit: the last (only) thread ends the process through plain `exit` ----
    "10: mov  eax, {nr_exit}",
    "    mov  edi, {st_exit}",
    "    syscall",
    "    jmp  90f",                  // `exit` returned: report it as a mode that did nothing

    // ---- store-unmapped ----
    "20: mov  ecx, {unmapped}",
    "    mov  qword ptr [rcx], rcx",
    "    jmp  90f",

    // ---- read-kernel ----
    "30: movabs rcx, {kernel}",
    "    mov  rcx, qword ptr [rcx]",
    "    jmp  90f",

    // ---- write-text ----
    "40: lea  rcx, [rip + _start]",
    "    mov  qword ptr [rcx], rcx",
    "    jmp  90f",

    // ---- exec-stack: a real `ret` is put there first, so that an executable stack
    //      returns here and is reported, rather than running into whatever follows ----
    "50: sub  rsp, 16",
    "    mov  byte ptr [rsp], 0xC3",
    "    mov  rcx, rsp",
    "    call rcx",
    "    jmp  90f",

    // ---- undefined ----
    "60: ud2",
    "    jmp  90f",

    // ---- privileged: `cli` with CPL 3 > IOPL 0 is #GP ----
    "70: cli",

    // ---- nothing faulted ----
    "90: mov  edi, {st_no_fault}",
    "91: mov  eax, {nr_exit_group}",
    "    syscall",
    "1:  jmp  1b",                   // never reached
    select = sym select_mode,
    m_exit = const MODE_EXIT,
    m_store = const MODE_STORE_UNMAPPED,
    m_read = const MODE_READ_KERNEL,
    m_text = const MODE_WRITE_TEXT,
    m_stack = const MODE_EXEC_STACK,
    m_undef = const MODE_UNDEFINED,
    m_priv = const MODE_PRIVILEGED,
    st_exit = const EXIT_MODE_STATUS,
    st_unknown = const UNKNOWN_MODE_STATUS,
    st_no_fault = const NO_FAULT_STATUS,
    unmapped = const UNMAPPED_VADDR,
    kernel = const KERNEL_VADDR,
    nr_exit = const nr::SYS_EXIT,
    nr_exit_group = const nr::SYS_EXIT_GROUP,
);

// aarch64: the same modes in the same order, with the same fall-through to label 90.
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".global _start",
    ".section .text._start,\"ax\"",
    "_start:",
    "    mov  x0, sp",
    "    bl   {select}",
    "    cmp  x0, {m_exit}",
    "    b.eq 10f",
    "    cmp  x0, {m_store}",
    "    b.eq 20f",
    "    cmp  x0, {m_read}",
    "    b.eq 30f",
    "    cmp  x0, {m_text}",
    "    b.eq 40f",
    "    cmp  x0, {m_stack}",
    "    b.eq 50f",
    "    cmp  x0, {m_undef}",
    "    b.eq 60f",
    "    cmp  x0, {m_priv}",
    "    b.eq 70f",
    "    mov  x0, {st_unknown}",
    "    b    91f",

    // ---- exit: the last (only) thread ends the process through plain `exit` ----
    "10: mov  x8, {nr_exit}",
    "    mov  x0, {st_exit}",
    "    svc  #0",
    "    b    90f",                  // `exit` returned: report it as a mode that did nothing

    // ---- store-unmapped ----
    "20: movz x9, :abs_g0_nc:{unmapped}",
    "    movk x9, :abs_g1:{unmapped}",
    "    str  x9, [x9]",
    "    b    90f",

    // ---- read-kernel ----
    "30: movz x9, :abs_g0_nc:{kernel}",
    "    movk x9, :abs_g1_nc:{kernel}",
    "    movk x9, :abs_g2_nc:{kernel}",
    "    movk x9, :abs_g3:{kernel}",
    "    ldr  x9, [x9]",
    "    b    90f",

    // ---- write-text ----
    "40: adr  x9, _start",
    "    str  x9, [x9]",
    "    b    90f",

    // ---- exec-stack: a real `ret` is put there first, so that an executable stack
    //      returns here and is reported, rather than running into whatever follows ----
    "50: sub  sp, sp, #16",
    "    movz w10, #0x03C0",
    "    movk w10, #0xD65F, lsl #16", // `ret`
    "    str  w10, [sp]",
    "    mov  x9, sp",
    "    blr  x9",
    "    b    90f",

    // ---- undefined ----
    "60: udf  #0",
    "    b    90f",

    // ---- privileged: mask IRQs, trapped at EL0 because SCTLR_EL1.UMA is 0 ----
    "70: msr  daifset, #2",

    // ---- nothing faulted ----
    "90: mov  x0, {st_no_fault}",
    "91: mov  x8, {nr_exit_group}",
    "    svc  #0",
    "1:  b    1b",                   // never reached
    select = sym select_mode,
    m_exit = const MODE_EXIT,
    m_store = const MODE_STORE_UNMAPPED,
    m_read = const MODE_READ_KERNEL,
    m_text = const MODE_WRITE_TEXT,
    m_stack = const MODE_EXEC_STACK,
    m_undef = const MODE_UNDEFINED,
    m_priv = const MODE_PRIVILEGED,
    st_exit = const EXIT_MODE_STATUS,
    st_unknown = const UNKNOWN_MODE_STATUS,
    st_no_fault = const NO_FAULT_STATUS,
    unmapped = const UNMAPPED_VADDR,
    kernel = const KERNEL_VADDR,
    nr_exit = const nr::SYS_EXIT,
    nr_exit_group = const nr::SYS_EXIT_GROUP,
);
