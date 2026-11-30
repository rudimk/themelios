//! Linux syscall-personality smoke-test binary (Phase 5.1).
//!
//! Loaded by the ELF loader and run with `Personality::Linux`, so its `syscall`s
//! go through the kernel's Linux dispatch table. Its `_start` exercises the core
//! 5.1 syscall surface and self-checks each result, then reports to a
//! kernel-mapped result page at `0x0600_0000`:
//!
//! ```text
//! [0x0600_0000] = RESULT_MAGIC
//! [0x0600_0008] = code   (0 = all checks passed; 1=fs, 2=brk, 3=mmap on failure)
//! ```
//!
//! Checks: TLS works and survives scheduling, `brk` growth + a write to the new heap
//! page, anonymous `mmap` + a write to the mapping, and a `write(1, …)` to the console.
//! Then `exit_group`. `0x0600_0800` (inside the result page) is used as the TLS base.
//!
//! # Two architectures (Phase 8.9)
//!
//! The four checks and the four result codes are the same on both. Two things differ, and
//! only one of them is a difference in *what is tested*:
//!
//! ## The syscall numbers come from the kernel's own table on aarch64
//!
//! The aarch64 block substitutes `nr::SYS_*` as `const` operands, so a number in this
//! file cannot disagree with the number the kernel dispatches on — the lesson 8.5b paid
//! for and `elf-smoke` already follows. The x86_64 block below keeps its literals and is
//! left untouched: this is an aarch64 sub-phase, and those literals are not unchecked
//! anyway — `test_linux_exec` runs this payload on amd64 and a wrong number there fails
//! it, which is a running check rather than an assertion about one.
//!
//! ## TLS is the one check whose *mechanism* differs
//!
//! x86 sets the thread pointer with `arch_prctl(ARCH_SET_FS)` because ring 3 cannot write
//! `FS_BASE` without `CR4.FSGSBASE`. **aarch64 has no `arch_prctl`** — `TPIDR_EL0` is RW
//! at EL0, so userspace sets its own thread pointer with one `msr` and there is nothing
//! for a syscall to do. So the aarch64 check writes the register directly, and then has
//! to earn the "survives scheduling" half of the claim that x86's `arch_prctl` return
//! value stands in for: it calls `sched_yield` between the write and the read-back and
//! requires both the register *and* the word it points at to have come through.
//!
//! What that yield actually proves is narrower than it first looks, and the difference was
//! established by mutation testing rather than by reading the code. The guess was that
//! `TPIDR_EL0` survives only because the *scheduler* reloads `Task::tpidr_el0` on every
//! switch, so an EL0 write with no kernel-side save would be lost at the first preemption.
//! **That is false.** `arch::aarch64::exceptions`' entry stub does `mrs x3, TPIDR_EL0` and
//! its exit stub `msr TPIDR_EL0, x3`, so the register is carried across every exception a
//! task takes **in that task's own frame** — userspace's write comes back on `eret`
//! regardless of what the scheduler did in between. Adding a save to the context switch
//! changed nothing: the suite stayed at 46/55 with it deleted.
//!
//! So this check exercises the frame path and the scheduler's restore *interacting*
//! correctly across a real reschedule, which is worth having and is more than the x86
//! payload does. It does not pin a kernel-side save, and no claim here says it does.
//! Fail code 1 covers TLS on both arches, so `test_linux_exec`'s message names neither
//! mechanism.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

/// The Linux syscall numbers for the architecture being built, single-sourced from the
/// kernel's own table (Phase 8.9).
///
/// Included by path, as `elf-smoke` includes the native ABI list: these crates are a
/// detached workspace, and the alternative is a second copy of the numbers that nothing
/// checks against the first. `allow(dead_code)`: the table declares every call the
/// personality implements and this crate issues five of them.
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
const RESULT_MAGIC: u64 = 0x5A11_D0C5_10AD_ED11;

/// Offset into the result page used as the TLS base — inside a page the kernel maps RW.
#[cfg(target_arch = "aarch64")]
const TLS_OFFSET: u64 = 0x800;

/// Sentinel written through the thread pointer and read back.
#[cfg(target_arch = "aarch64")]
const TLS_SENTINEL: u64 = 0xF5BA_5E12_3456_7890;

/// Sentinel written to the freshly-grown heap page and read back.
#[cfg(target_arch = "aarch64")]
const HEAP_SENTINEL: u64 = 0x3434_3434_3434_3434;

/// Sentinel written to the anonymous mapping and read back.
#[cfg(target_arch = "aarch64")]
const MMAP_SENTINEL: u64 = 0x3D3D_3D3D_3D3D_3D3D;

// aarch64: the same four checks and the same four result codes.
//
// Three A64 mechanics worth naming, since none has an x86 counterpart in the block below:
//
//   * **`LOAD64`.** A 64-bit immediate needs a `movz`/`movk` quartet where x86 has one
//     `movabs`. Written once as an assembler macro over the `const` operands rather than
//     four times per constant: the hazard is a mistyped `:abs_gN_nc:` lane, which yields a
//     program that runs and compares against the wrong value.
//   * **The result page is held in `x19` and the failure code in `x20`**, so the four
//     report paths are `mov x20, #N; b 8f` against x86's four copies of a three-store
//     block. Same output, a fifth of the assembly.
//   * **`mov x9, #-4096`** assembles to `movn` and gives the unsigned bound Linux error
//     returns live above, as x86's `0xFFFFFFFFFFFFF000` does.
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
    "    mov  x19, {result}",     // x19 = result page, held throughout
    "    mov  x20, xzr",          // x20 = failure code; 0 = every check passed

    // ---- TLS: write TPIDR_EL0 at EL0, survive a yield, read back through it ----
    "    add  x21, x19, {tls_off}", // TLS base, inside the RW result page
    "    msr  tpidr_el0, x21",
    "    LOAD64 x10, {tls_sentinel}",
    "    mrs  x11, tpidr_el0",    // read the register back, not the value we wrote
    "    str  x10, [x11]",        // ... and store through it
    "    mov  x8, {nr_yield}",
    "    svc  #0",                // force a context switch between the write and the read
    "    mrs  x11, tpidr_el0",
    "    cmp  x11, x21",
    "    b.ne 2f",                // thread pointer not preserved -> code 1
    "    ldr  x12, [x11]",
    "    cmp  x12, x10",
    "    b.ne 2f",                // TLS read-back mismatch -> code 1

    // ---- brk(0) then grow by a page, write to the new page ----
    "    mov  x8, {nr_brk}",
    "    mov  x0, xzr",           // brk(0) -> current break
    "    svc  #0",
    "    mov  x22, x0",           // x22 = brk base
    "    add  x0, x22, #0x1000",
    "    mov  x8, {nr_brk}",
    "    svc  #0",                // brk(base + 0x1000)
    "    cmp  x0, x22",
    "    b.ls 3f",                // must advance -> else code 2
    "    LOAD64 x10, {heap_sentinel}",
    "    str  x10, [x22]",
    "    ldr  x11, [x22]",
    "    cmp  x11, x10",
    "    b.ne 3f",

    // ---- mmap(NULL, 0x1000, RW, MAP_ANON|MAP_PRIVATE, -1, 0) ----
    "    mov  x8, {nr_mmap}",
    "    mov  x0, xzr",           // addr = NULL
    "    mov  x1, #0x1000",       // len
    "    mov  x2, #3",            // PROT_READ|PROT_WRITE
    "    mov  x3, #0x22",         // MAP_PRIVATE|MAP_ANONYMOUS
    "    mov  x4, #-1",           // fd
    "    mov  x5, xzr",           // offset
    "    svc  #0",
    "    mov  x23, x0",
    "    mov  x9, #-4096",        // error returns are >= -4096 (unsigned high)
    "    cmp  x23, x9",
    "    b.hs 4f",                // mmap failed -> code 3
    "    LOAD64 x10, {mmap_sentinel}",
    "    str  x10, [x23]",
    "    ldr  x11, [x23]",
    "    cmp  x11, x10",
    "    b.ne 4f",

    // ---- write(1, msg, len) : prove stdout reaches the console ----
    "    mov  x8, {nr_write}",
    "    mov  x0, #1",            // fd 1
    "    adr  x1, 5f",            // msg
    "    mov  x2, #15",           // len of "linux-smoke ok\n"
    "    svc  #0",
    "    b    8f",                // success: x20 is still 0

    // ---- failure paths: the code only ----
    "2:  mov  x20, #1",           // TLS
    "    b    8f",
    "3:  mov  x20, #2",           // brk
    "    b    8f",
    "4:  mov  x20, #3",           // mmap

    // ---- report magic + code, then exit_group(0) ----
    "8:  LOAD64 x10, {magic}",
    "    str  x10, [x19]",
    "    str  x20, [x19, #8]",
    "    mov  x8, {nr_exit_group}",
    "    mov  x0, xzr",
    "    svc  #0",
    "1:  b 1b",                   // never reached

    // message data
    "5:  .ascii \"linux-smoke ok\\n\"",
    result = const RESULT_VADDR,
    magic = const RESULT_MAGIC,
    tls_off = const TLS_OFFSET,
    tls_sentinel = const TLS_SENTINEL,
    heap_sentinel = const HEAP_SENTINEL,
    mmap_sentinel = const MMAP_SENTINEL,
    nr_yield = const nr::SYS_SCHED_YIELD,
    nr_brk = const nr::SYS_BRK,
    nr_mmap = const nr::SYS_MMAP,
    nr_write = const nr::SYS_WRITE,
    nr_exit_group = const nr::SYS_EXIT_GROUP,
);

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".global _start",
    ".section .text._start,\"ax\"",
    "_start:",

    // ---- arch_prctl(ARCH_SET_FS, 0x6000800) : set the TLS base ----
    "    mov  rax, 158",             // arch_prctl
    "    mov  rdi, 0x1002",          // ARCH_SET_FS
    "    mov  rsi, 0x6000800",       // TLS base (inside the result page, mapped RW)
    "    syscall",
    "    test rax, rax",
    "    jnz  2f",                   // arch_prctl must return 0
    "    movabs rax, 0xF5BA5E1234567890",
    "    mov  qword ptr fs:[0], rax",// write via %fs
    "    mov  rbx, qword ptr fs:[0]",// read back via %fs
    "    cmp  rbx, rax",
    "    jne  2f",                   // TLS mismatch -> fail code 1

    // ---- brk(0) then grow, write to the new page ----
    "    mov  rax, 12",             // brk
    "    xor  rdi, rdi",            // brk(0) -> current break
    "    syscall",
    "    mov  r12, rax",            // r12 = brk base
    "    lea  rdi, [r12 + 0x1000]",
    "    mov  rax, 12",
    "    syscall",                  // brk(base + 0x1000)
    "    cmp  rax, r12",
    "    jbe  3f",                  // must advance -> else fail code 2
    "    mov  qword ptr [r12], 0x34343434",
    "    mov  rcx, qword ptr [r12]",
    "    cmp  rcx, 0x34343434",
    "    jne  3f",

    // ---- mmap(NULL, 0x1000, RW, MAP_ANON|MAP_PRIVATE, -1, 0) ----
    "    mov  rax, 9",              // mmap
    "    xor  rdi, rdi",            // addr = NULL
    "    mov  rsi, 0x1000",         // len
    "    mov  rdx, 3",              // PROT_READ|PROT_WRITE
    "    mov  r10, 0x22",           // MAP_PRIVATE|MAP_ANONYMOUS
    "    mov  r8,  -1",             // fd
    "    xor  r9,  r9",             // offset
    "    syscall",
    "    mov  r13, rax",
    "    mov  rcx, 0xFFFFFFFFFFFFF000", // error returns are >= -4096 (unsigned high)
    "    cmp  r13, rcx",
    "    jae  4f",                  // mmap failed -> fail code 3
    "    mov  qword ptr [r13], 0x3D3D3D3D",
    "    mov  rdx, qword ptr [r13]",
    "    cmp  rdx, 0x3D3D3D3D",
    "    jne  4f",

    // ---- write(1, msg, len) : prove stdout reaches the console ----
    "    mov  rax, 1",             // write
    "    mov  rdi, 1",             // fd 1
    "    lea  rsi, [rip + 5f]",    // msg
    "    mov  rdx, 15",            // len of "linux-smoke ok\n"
    "    syscall",

    // ---- success: magic + code 0 ----
    "    mov  rbx, 0x6000000",
    "    movabs rax, 0x5A11D0C510ADED11",
    "    mov  qword ptr [rbx], rax",
    "    mov  qword ptr [rbx + 8], 0",
    "    jmp  9f",

    // ---- failure paths: magic + code {1,2,3} ----
    "2:  mov rbx, 0x6000000",       // fs failure
    "    movabs rax, 0x5A11D0C510ADED11",
    "    mov  qword ptr [rbx], rax",
    "    mov  qword ptr [rbx + 8], 1",
    "    jmp  9f",
    "3:  mov rbx, 0x6000000",       // brk failure
    "    movabs rax, 0x5A11D0C510ADED11",
    "    mov  qword ptr [rbx], rax",
    "    mov  qword ptr [rbx + 8], 2",
    "    jmp  9f",
    "4:  mov rbx, 0x6000000",       // mmap failure
    "    movabs rax, 0x5A11D0C510ADED11",
    "    mov  qword ptr [rbx], rax",
    "    mov  qword ptr [rbx + 8], 3",

    // ---- exit_group(0) ----
    "9:  mov rax, 231",
    "    xor rdi, rdi",
    "    syscall",
    "1:  jmp 1b",                   // never reached

    // message data
    "5:  .ascii \"linux-smoke ok\\n\"",
);
