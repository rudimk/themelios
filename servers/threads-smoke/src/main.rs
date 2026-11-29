//! Linux threads/futex smoke-test binary (Phase 5.3).
//!
//! `_start` mmaps a child stack, `clone`s a thread, has the child write a magic
//! and `exit(60)`, then **joins** by `futex`-waiting on the `CLONE_CHILD_CLEARTID`
//! word until the kernel zeroes it on the child's exit — exercising clone +
//! CLONE_SETTLS + CHILD_SETTID/CLEARTID + futex WAIT/WAKE + thread exit. Reports
//! to the result page at `0x0600_0000`:
//! ```text
//! [0x0600_0000] = RESULT_MAGIC
//! [0x0600_0008] = code   (0 = ok; 1 = child magic missing; 2 = clone failed;
//!                         3 = CLONE_CHILD_SETTID wrote the TID somewhere else)
//! ```
//! Scratch: child magic at `0x0600_0808`, CLEARTID/join word at `0x0600_0810`,
//! the child's start gate at `0x0600_0818`, the child's TLS base at `0x0600_0900`.
//!
//! # Fail code 3, and why the join alone was not enough (Phase 8.9)
//!
//! `clone` is the one syscall whose argument *positions* differ between the two
//! architectures: arm64 selects `CONFIG_CLONE_BACKWARDS`, so it is
//! `clone(flags, newsp, parent_tid, tls, child_tid)` against x86_64's
//! `(…, child_tid, tls)`. Read in the wrong order, the kernel writes the child TID
//! through the pointer the caller meant as its TLS base and installs the join word as the
//! thread pointer. It compiles and it runs.
//!
//! The join this smoke already performed **would not have caught that**, and not because
//! it is weak — because it would have caught it *by a race*. Under the swap the kernel
//! never writes the join word, so the parent's first read finds 0, reads that as "the
//! child already exited", and proceeds straight to the child-magic check. Whether that
//! check then passes depends on whether the child has been scheduled yet. A test whose
//! verdict depends on scheduling order is worse than no test.
//!
//! So code 3 asserts the positive fact: **`CLONE_CHILD_SETTID` wrote the TID that `clone`
//! returned, at the address passed as `child_tid`.** Deterministic in both directions,
//! which needs one addition — a **start gate**. Without it the child could exit, and
//! `CLONE_CHILD_CLEARTID` zero the word, before the parent reads it, so a correct kernel
//! would fail intermittently. The child therefore waits for the parent to open the gate
//! before doing anything observable, and the parent opens it only after the TID check.
//!
//! The wait is `sched_yield` in a bounded loop rather than a spin: a spin burns a whole
//! quantum under TCG to no purpose, and a bound means that if the gate never opens — the
//! parent having already branched to a failure path — the child proceeds and the process
//! still terminates through the parent's `exit_group` instead of hanging the suite.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

/// The Linux syscall numbers for the architecture being built, single-sourced from the
/// kernel's own table (Phase 8.9). See `linux-smoke` for why this is an include.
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

/// The kernel-mapped result page. Must match `RESULT_VADDR` in the kernel test.
#[cfg(target_arch = "aarch64")]
const RESULT_VADDR: u64 = 0x0600_0000;

/// The value the kernel checks for. Must match `RESULT_MAGIC` in the kernel test.
#[cfg(target_arch = "aarch64")]
const RESULT_MAGIC: u64 = 0x7C0D_E57C_0DE5_7C01;

/// Written by the child, checked by the parent after the join.
#[cfg(target_arch = "aarch64")]
const CHILD_MAGIC: u64 = 0xC411_D0C0_DE11_0001;

/// Offsets into the result page. The first two match the x86_64 block's literals.
#[cfg(target_arch = "aarch64")]
const CHILD_MAGIC_OFFSET: u64 = 0x808;
/// The `CLONE_CHILD_SETTID`/`CLEARTID` word — the join word.
#[cfg(target_arch = "aarch64")]
const JOIN_OFFSET: u64 = 0x810;
/// The child's start gate (Phase 8.9; see the module docs).
#[cfg(target_arch = "aarch64")]
const GATE_OFFSET: u64 = 0x818;
/// The child's TLS base, passed as `clone`'s `tls` argument.
#[cfg(target_arch = "aarch64")]
const TLS_OFFSET: u64 = 0x900;

/// `CLONE_VM|FS|FILES|SIGHAND|THREAD|SETTLS|CHILD_SETTID|CHILD_CLEARTID`.
///
/// The flag *values* are architecture-independent (unlike the argument positions), so this
/// is the same number the x86_64 block passes.
#[cfg(target_arch = "aarch64")]
const CLONE_FLAGS: u64 = 0x129_0F00;

/// How many `sched_yield`s the child gives the parent to open the gate.
#[cfg(target_arch = "aarch64")]
const GATE_YIELDS: u64 = 4096;

// aarch64. Two differences from the x86_64 block beyond the instruction set:
//
//   * **`clone`'s arguments 3 and 4 are swapped** — `tls` in `x3`, `child_tid` in `x4` —
//     because arm64 selects `CONFIG_CLONE_BACKWARDS`. This is the userspace half of the
//     same fact `linux::thread::sys_clone` handles on the kernel side; either one alone
//     is wrong.
//   * **The child recomputes its addresses from the `const`s** rather than inheriting
//     registers. The x86_64 child does the same thing with absolute literals, and it is
//     not optional: the kernel enters the child through `enter_el0_with_args`, which sets
//     `x0`-`x3` and leaves the callee-saved registers holding whatever the trampoline
//     left — not a copy of the parent's, as a real `clone` would give.
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".macro LOAD64 reg, val",
    "    movz \\reg, :abs_g0_nc:\\val",
    "    movk \\reg, :abs_g1_nc:\\val",
    "    movk \\reg, :abs_g2_nc:\\val",
    "    movk \\reg, :abs_g3:\\val",
    ".endm",
    ".global _start",
    ".section .text._start,\"ax\"",
    "_start:",
    "    mov  x19, {result}",              // result page, held throughout (parent only)
    "    mov  x20, xzr",                   // failure code; 0 = every check passed
    "    add  x24, x19, {magic_off}",      // child-magic slot
    "    add  x25, x19, {join_off}",       // CLONE_CHILD_SETTID/CLEARTID join word
    "    add  x26, x19, {gate_off}",       // the child's start gate
    "    add  x27, x19, {tls_off}",        // the child's TLS base
    "    str  xzr, [x26]",                 // gate closed
    "    str  xzr, [x24]",                 // no child magic yet
    "    mov  x28, #-4096",                // error returns are >= -4096 (unsigned)

    // ---- mmap a child stack (anon, 0x1000) ----
    "    mov  x8, {nr_mmap}",
    "    mov  x0, xzr",
    "    mov  x1, #0x1000",
    "    mov  x2, #3",                     // PROT_READ|WRITE
    "    mov  x3, #0x22",                  // MAP_PRIVATE|MAP_ANONYMOUS
    "    mov  x4, #-1",
    "    mov  x5, xzr",
    "    svc  #0",
    "    cmp  x0, x28",
    "    b.hs 16f",                        // mmap failed -> code 2
    "    add  x23, x0, #0x1000",           // x23 = child stack top

    // ---- clone(flags, stack, parent_tid, tls, child_tid)  <- CLONE_BACKWARDS ----
    "    mov  x8, {nr_clone}",
    // `LOAD64` rather than `mov`: the flag word needs two halfwords (0x0F00 at lane 0,
    // 0x0129 at lane 1), so it is not a `movz` immediate.
    "    LOAD64 x0, {clone_flags}",
    "    mov  x1, x23",                    // child stack
    "    mov  x2, xzr",                    // parent_tid (unused)
    "    mov  x3, x27",                    // tls         — position 3 on arm64
    "    mov  x4, x25",                    // child_tid   — position 4 on arm64
    "    svc  #0",
    "    cbz  x0, 11f",                    // x0 == 0 -> child
    "    cmp  x0, x28",
    "    b.hs 16f",                        // clone returned an error -> code 2
    "    mov  x22, x0",                    // x22 = the child TID clone reported

    // ---- CLONE_CHILD_SETTID must have written that TID at `child_tid` ----
    //
    // The whole point of fail code 3: this is the check the argument swap fails. Read as
    // 32 bits because the kernel writes a `u32` there, as Linux does.
    "    ldr  w10, [x25]",
    "    cmp  w10, w22",
    "    b.ne 15f",                        // TID not at child_tid -> code 3

    // ---- let the child run: it has been waiting on the gate ----
    "    mov  x10, #1",
    "    str  x10, [x26]",

    // ---- join: futex-wait until the kernel clears the word on the child's exit ----
    "10: ldr  w9, [x25]",
    "    cbz  w9, 13f",                    // cleared -> the child exited -> joined
    "    mov  x8, {nr_futex}",
    "    mov  x0, x25",
    "    mov  x1, xzr",                    // FUTEX_WAIT
    "    mov  w2, w9",                     // expected current value
    "    mov  x3, xzr",                    // no timeout
    "    svc  #0",
    "    b    10b",

    // ---- child: wait for the gate, write the magic, exit this thread ----
    "11: mov  x12, {result}",
    "    add  x13, x12, {gate_off}",
    "    mov  x16, {gate_yields}",
    "12: ldr  x14, [x13]",
    "    cbnz x14, 17f",                   // gate open
    "    mov  x8, {nr_yield}",
    "    svc  #0",
    "    sub  x16, x16, #1",
    "    cbnz x16, 12b",                   // bound expired: fall through regardless
    "17: add  x14, x12, {magic_off}",
    "    LOAD64 x15, {child_magic}",
    "    str  x15, [x14]",
    "    mov  x8, {nr_exit}",              // exit (this thread only)
    "    mov  x0, xzr",
    "    svc  #0",
    "9:  b 9b",                            // unreachable

    // ---- joined: the child must actually have run ----
    "13: ldr  x10, [x24]",
    "    LOAD64 x11, {child_magic}",
    "    cmp  x10, x11",
    "    b.ne 14f",                        // child magic missing -> code 1
    "    b    18f",

    // ---- failure paths: the code only ----
    "14: mov  x20, #1",
    "    b    18f",
    "15: mov  x20, #3",
    "    b    18f",
    "16: mov  x20, #2",

    // ---- report magic + code, then exit_group(0) ----
    "18: LOAD64 x10, {magic}",
    "    str  x10, [x19]",
    "    str  x20, [x19, #8]",
    "    mov  x8, {nr_exit_group}",
    "    mov  x0, xzr",
    "    svc  #0",
    "1:  b 1b",                            // never reached
    result = const RESULT_VADDR,
    magic = const RESULT_MAGIC,
    child_magic = const CHILD_MAGIC,
    magic_off = const CHILD_MAGIC_OFFSET,
    join_off = const JOIN_OFFSET,
    gate_off = const GATE_OFFSET,
    tls_off = const TLS_OFFSET,
    clone_flags = const CLONE_FLAGS,
    gate_yields = const GATE_YIELDS,
    nr_mmap = const nr::SYS_MMAP,
    nr_clone = const nr::SYS_CLONE,
    nr_futex = const nr::SYS_FUTEX,
    nr_yield = const nr::SYS_SCHED_YIELD,
    nr_exit = const nr::SYS_EXIT,
    nr_exit_group = const nr::SYS_EXIT_GROUP,
);

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".global _start",
    ".section .text._start,\"ax\"",
    "_start:",

    // ---- Phase 8.9: the start gate and the child-magic slot start clear ----
    //
    // The TID check and the gate are added on **both** architectures, although the
    // argument swap they guard against is aarch64's. What `sys_clone` actually carries is
    // a `#[cfg]` with one binding per architecture, so an assertion on one side would
    // leave the other side's branch unchecked — and this payload is the only thing that
    // checks either. The result codes stay in step as well.
    "    mov  qword ptr [0x6000818], 0",
    "    mov  qword ptr [0x6000808], 0",

    // ---- mmap a child stack (anon, 0x1000) ----
    "    mov  rax, 9",
    "    xor  rdi, rdi",
    "    mov  rsi, 0x1000",
    "    mov  rdx, 3",                 // PROT_READ|WRITE
    "    mov  r10, 0x22",              // MAP_PRIVATE|MAP_ANONYMOUS
    "    mov  r8,  -1",
    "    xor  r9,  r9",
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",
    "    cmp  rax, rcx",
    "    jae  8f",                     // mmap failed -> code 2
    "    lea  r15, [rax + 0x1000]",    // r15 = child stack top

    // ---- clone(thread) ----
    "    mov  rax, 56",
    "    mov  rdi, 0x1290F00",         // VM|FS|FILES|SIGHAND|THREAD|SETTLS|CHILD_SETTID|CHILD_CLEARTID
    "    mov  rsi, r15",               // child stack
    "    xor  rdx, rdx",              // parent_tid (unused)
    "    mov  r10, 0x6000810",        // child_tid / CLEARTID join word
    "    mov  r8,  0x6000900",        // tls (fs base for the child)
    "    syscall",
    "    test rax, rax",
    "    jz   3f",                     // rax == 0 -> child

    // ---- parent: join by futex-waiting until the CLEARTID word is 0 ----
    "    mov  rcx, 0xFFFFFFFFFFFFF000",
    "    cmp  rax, rcx",
    "    jae  8f",                     // clone returned an error -> code 2
    "    mov  r14, rax",               // r14 = the child TID clone reported

    // ---- CLONE_CHILD_SETTID must have written that TID at `child_tid` (8.9) ----
    //
    // Read as 32 bits, which is what the kernel writes there. Deterministic because the
    // child is still parked on the gate, so CLEARTID cannot have zeroed the word yet.
    "    mov  ecx, dword ptr [0x6000810]",
    "    cmp  ecx, r14d",
    "    jne  11f",                    // TID not at child_tid -> code 3

    // ---- let the child run ----
    "    mov  qword ptr [0x6000818], 1",
    "2:  mov ecx, dword ptr [0x6000810]",
    "    test ecx, ecx",
    "    jz   4f",                     // word cleared -> child exited -> joined
    "    mov  rax, 202",              // futex
    "    mov  rdi, 0x6000810",
    "    xor  rsi, rsi",              // FUTEX_WAIT
    "    mov  edx, ecx",              // expected current value
    "    xor  r10, r10",             // no timeout
    "    syscall",
    "    jmp  2b",

    // ---- child: wait for the gate, write magic, then exit(60) (thread exit) ----
    //
    // Addresses are absolute literals rather than inherited registers because the kernel's
    // thread trampoline enters the child with `rax = 0` and everything else holding
    // whatever it left — not a copy of the parent's registers, as a real `clone` gives.
    // The gate wait is bounded and yields: if the parent already branched to a failure
    // path the gate never opens, and the child must not hang the suite waiting for it.
    "3:  mov r13, 4096",               // yields to give the parent
    "12: mov rcx, qword ptr [0x6000818]",
    "    test rcx, rcx",
    "    jnz  13f",                    // gate open
    "    mov  rax, 24",                // sched_yield
    "    syscall",
    "    dec  r13",
    "    jnz  12b",                    // bound expired: fall through regardless
    "13: mov rcx, 0x6000808",
    "    movabs rax, 0xC411D0C0DE110001",
    "    mov  qword ptr [rcx], rax",
    "    mov  rax, 60",               // exit (this thread)
    "    xor  rdi, rdi",
    "    syscall",
    "9:  jmp 9b",                      // unreachable

    // ---- joined: verify the child ran, then report success ----
    "4:  mov rcx, 0x6000808",
    "    mov  rax, qword ptr [rcx]",
    "    movabs rdx, 0xC411D0C0DE110001",
    "    cmp  rax, rdx",
    "    jne  7f",                     // child magic missing -> code 1
    "    mov  rbx, 0x6000000",
    "    movabs rax, 0x7C0DE57C0DE57C01",
    "    mov  qword ptr [rbx], rax",
    "    mov  qword ptr [rbx + 8], 0",
    "    jmp  10f",

    // ---- failure paths ----
    "7:  mov rbx, 0x6000000",          // child magic missing
    "    movabs rax, 0x7C0DE57C0DE57C01",
    "    mov  qword ptr [rbx], rax",
    "    mov  qword ptr [rbx + 8], 1",
    "    jmp  10f",
    "8:  mov rbx, 0x6000000",          // clone/mmap failed
    "    movabs rax, 0x7C0DE57C0DE57C01",
    "    mov  qword ptr [rbx], rax",
    "    mov  qword ptr [rbx + 8], 2",
    "    jmp 10f",
    "11: mov rbx, 0x6000000",          // CLONE_CHILD_SETTID wrote the TID elsewhere
    "    movabs rax, 0x7C0DE57C0DE57C01",
    "    mov  qword ptr [rbx], rax",
    "    mov  qword ptr [rbx + 8], 3",

    // ---- exit_group(0) ----
    "10: mov rax, 231",
    "    xor rdi, rdi",
    "    syscall",
    "1:  jmp 1b",
);
