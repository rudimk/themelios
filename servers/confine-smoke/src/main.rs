//! Container rootfs-confinement smoke-test binary (Phase 6.1b).
//!
//! Run as a **confined** container `/init` (the process has rootfs base
//! `/c/<id>`), over a mount that also has a real `/host_secret` file staged at its
//! **root** (outside any container base). `_start` proves the confinement is
//! enforced on the live syscall path:
//!
//!   1. **positive control** — `openat("/only", O_RDONLY)` succeeds (its own file,
//!      staged under `/c/<id>/only`; proves the FS path works and the base maps
//!      correctly, not all-deny);
//!   2. **root escape blocked** — `openat("/host_secret")` must **fail**: the base
//!      maps it to `/c/<id>/host_secret`, which does not exist. If it returned a
//!      valid fd, confinement is broken (the container reached the mount root).
//!   3. **`..` escape blocked** — `openat("../../../../host_secret")` must also
//!      fail: `..` clamps to `/host_secret`, then the base applies → still
//!      `/c/<id>/host_secret`.
//!
//! Reports to the kernel-mapped result page at `0x0600_0000`:
//! ```text
//! [0x0600_0000] = RESULT_MAGIC (0xC0F1_11ED_0ADE_D011)
//! [0x0600_0008] = code (0 = all pass; 1 = own-file open failed; 2 = /host_secret
//!                 was OPENABLE (confinement broken); 3 = ../ escape was openable)
//! ```
//! then `exit_group(0)`.
//!
//! # Two architectures (Phase 8.9)
//!
//! The three checks and the three result codes are identical; the aarch64 block
//! substitutes `nr::SYS_*` as `const` operands so its numbers come from the kernel's own
//! table, and the x86_64 block is left as it was. See `linux-smoke` for the reasoning.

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
const RESULT_MAGIC: u64 = 0xC0F1_110E_0ADE_D011;

/// `AT_FDCWD`, negated at the use site.
#[cfg(target_arch = "aarch64")]
const AT_FDCWD: u64 = 100;

// aarch64: the same three checks in the same order, reporting the same three codes.
// See `linux-smoke` for `LOAD64` and the `x19`/`x20` convention.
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
    "    mov  x19, {result}",
    "    mov  x20, xzr",
    "    mov  x28, #-4096",            // error returns are >= -4096 (unsigned)

    // ---- (1) positive control: openat("/only") must SUCCEED ----
    "    mov  x8, {nr_openat}",
    "    mov  x0, #-{at_fdcwd}",       // AT_FDCWD
    "    adr  x1, 10f",                // "/only"
    "    mov  x2, xzr",                // O_RDONLY
    "    mov  x3, xzr",
    "    svc  #0",
    "    cmp  x0, x28",
    "    b.hs 2f",                     // own file open failed -> code 1

    // ---- (2) openat("/host_secret") must FAIL (confined; not at the root) ----
    "    mov  x8, {nr_openat}",
    "    mov  x0, #-{at_fdcwd}",
    "    adr  x1, 11f",                // "/host_secret"
    "    mov  x2, xzr",
    "    mov  x3, xzr",
    "    svc  #0",
    "    cmp  x0, x28",
    "    b.lo 3f",                     // got a valid fd -> confinement broken -> code 2

    // ---- (3) openat("../../../../host_secret") must FAIL (clamp + base) ----
    "    mov  x8, {nr_openat}",
    "    mov  x0, #-{at_fdcwd}",
    "    adr  x1, 12f",                // "../../../../host_secret"
    "    mov  x2, xzr",
    "    mov  x3, xzr",
    "    svc  #0",
    "    cmp  x0, x28",
    "    b.lo 4f",                     // escape opened a valid fd -> code 3
    "    b    18f",

    // ---- failure paths: the code only ----
    "2:  mov  x20, #1",
    "    b    18f",
    "3:  mov  x20, #2",
    "    b    18f",
    "4:  mov  x20, #3",

    // ---- report magic + code, then exit_group(0) ----
    "18: LOAD64 x10, {magic}",
    "    str  x10, [x19]",
    "    str  x20, [x19, #8]",
    "    mov  x8, {nr_exit_group}",
    "    mov  x0, xzr",
    "    svc  #0",
    "1:  b 1b",

    // path data
    "10: .asciz \"/only\"",
    "11: .asciz \"/host_secret\"",
    "12: .asciz \"../../../../host_secret\"",
    result = const RESULT_VADDR,
    magic = const RESULT_MAGIC,
    at_fdcwd = const AT_FDCWD,
    nr_openat = const nr::SYS_OPENAT,
    nr_exit_group = const nr::SYS_EXIT_GROUP,
);

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".global _start",
    ".section .text._start,\"ax\"",
    "_start:",

    // ---- (1) positive control: openat("/only") must SUCCEED ----
    "    mov  rax, 257",
    "    mov  rdi, -100",              // AT_FDCWD
    "    lea  rsi, [rip + 10f]",       // "/only"
    "    xor  rdx, rdx",               // O_RDONLY
    "    xor  r10, r10",
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",// error returns are >= -4096 (unsigned)
    "    cmp  rax, rcx",
    "    jae  2f",                     // own file open failed -> code 1

    // ---- (2) openat("/host_secret") must FAIL (confined; not at the root) ----
    "    mov  rax, 257",
    "    mov  rdi, -100",
    "    lea  rsi, [rip + 11f]",       // "/host_secret"
    "    xor  rdx, rdx",
    "    xor  r10, r10",
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",
    "    cmp  rax, rcx",
    "    jb   3f",                     // got a valid fd -> confinement broken -> code 2

    // ---- (3) openat("../../../../host_secret") must FAIL (clamp + base) ----
    "    mov  rax, 257",
    "    mov  rdi, -100",
    "    lea  rsi, [rip + 12f]",       // "../../../../host_secret"
    "    xor  rdx, rdx",
    "    xor  r10, r10",
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",
    "    cmp  rax, rcx",
    "    jb   4f",                     // escape opened a valid fd -> code 3

    // ---- success: magic + code 0 ----
    "    mov  rbx, 0x6000000",
    "    movabs rax, 0xC0F1110E0ADED011",
    "    mov  qword ptr [rbx], rax",
    "    mov  qword ptr [rbx + 8], 0",
    "    jmp  9f",

    // ---- failure paths ----
    "2:  mov rbx, 0x6000000",
    "    movabs rax, 0xC0F1110E0ADED011",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 1",
    "    jmp 9f",
    "3:  mov rbx, 0x6000000",
    "    movabs rax, 0xC0F1110E0ADED011",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 2",
    "    jmp 9f",
    "4:  mov rbx, 0x6000000",
    "    movabs rax, 0xC0F1110E0ADED011",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 3",

    // ---- exit_group(0) ----
    "9:  mov rax, 231",
    "    xor rdi, rdi",
    "    syscall",
    "1:  jmp 1b",

    // path data
    "10: .asciz \"/only\"",
    "11: .asciz \"/host_secret\"",
    "12: .asciz \"../../../../host_secret\"",
);
