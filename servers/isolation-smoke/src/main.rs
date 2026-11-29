//! Container-isolation smoke-test binary (Phase 5.7).
//!
//! Run with `Personality::Linux` and a container rootfs mount that stages a file
//! `/only` (known contents). As a container `/init`, `_start` proves the
//! isolation boundary is *enforced on the live syscall path*:
//!
//!   1. **positive control** — `openat("/only", O_RDONLY)` + `read` succeeds
//!      (the FS syscall path works; this is not a vacuous all-deny test);
//!   2. **live-clamp proof** — `openat("../../../../only", O_RDONLY)` must succeed
//!      *and* read bytes **identical** to (1). `..` clamps back to `/only`, so the
//!      escape resolves to the same file. (A bare `-ENOENT` on a host path would
//!      prove nothing — a container has one mount and no host root, so the miss
//!      happens whether the clamp works or not. The byte-match is what proves the
//!      clamp is live.)
//!   3. **genuine absence** — `openat("/nonesuch")` must fail (`-ENOENT`);
//!   4. **socket denied** — `socket(AF_INET, SOCK_DGRAM, 0)` must return exactly
//!      `-EPERM` (the container holds no `SOCKET_FACTORY` capability).
//!
//! Reports to the kernel-mapped result page at `0x0600_0000`:
//! ```text
//! [0x0600_0000] = RESULT_MAGIC (0x1501_A710_0ADE_D011)
//! [0x0600_0008] = code  (0 = all checks passed; else the first failing step:
//!                        1=open, 2=read, 3=clamp-open/read, 4=byte-mismatch,
//!                        5=phantom-file, 6=socket-allowed, 7=socket-wrong-errno)
//! [0x0600_0010] = first 8 bytes read from /only (debug)
//! ```
//! then `exit_group(0)`. Read buffers live inside the result page
//! (`0x0600_0800` direct, `0x0600_0840` clamped).
//!
//! # Two architectures (Phase 8.9)
//!
//! The five checks and the seven result codes are identical; the aarch64 block substitutes
//! `nr::SYS_*` as `const` operands so its numbers come from the kernel's own table, and
//! the x86_64 block is left as it was. See `linux-smoke` for the reasoning.
//!
//! Check (4) is the one worth a second look on this architecture. `socket` is **198** in
//! the `asm-generic` table against 41 on x86_64, and what the check requires is not "it
//! failed" but **exactly `-EPERM`**. A wrong number would not produce `-EPERM`: the
//! dispatcher would fall through to `-ENOSYS` and the smoke would report code 7
//! ("denied but wrong errno") rather than passing — which is the distinction that makes
//! this a capability test rather than a test that the call was unimplemented.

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
const RESULT_MAGIC: u64 = 0x1501_A710_0ADE_D011;

/// Offset into the result page used for the direct read.
#[cfg(target_arch = "aarch64")]
const DIRECT_BUF_OFFSET: u64 = 0x800;

/// Offset into the result page used for the clamped read — a *different* buffer, so the
/// two reads cannot agree by having overwritten each other.
#[cfg(target_arch = "aarch64")]
const CLAMPED_BUF_OFFSET: u64 = 0x840;

/// `AT_FDCWD`, negated at the use site.
#[cfg(target_arch = "aarch64")]
const AT_FDCWD: u64 = 100;

// aarch64: the same five checks in the same order, reporting the same seven codes.
// `x19` holds the result page, `x20` the failure code, `x24`/`x25` the two read buffers
// and `x28` the unsigned error bound. See `linux-smoke` for `LOAD64`.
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
    "    add  x24, x19, {direct_off}",
    "    add  x25, x19, {clamped_off}",
    "    mov  x28, #-4096",            // error returns are >= -4096 (unsigned)
    "    mov  x21, xzr",               // the direct-read word, reported at +16

    // ---- (1) openat(AT_FDCWD, "/only", O_RDONLY) ----
    "    mov  x8, {nr_openat}",
    "    mov  x0, #-{at_fdcwd}",
    "    adr  x1, 10f",                // "/only"
    "    mov  x2, xzr",                // O_RDONLY
    "    mov  x3, xzr",
    "    svc  #0",
    "    cmp  x0, x28",
    "    b.hs 2f",                     // open failed -> code 1
    "    mov  x22, x0",                // x22 = fd

    // ---- read(fd, direct buf, 8) ----
    "    mov  x8, {nr_read}",
    "    mov  x0, x22",
    "    mov  x1, x24",
    "    mov  x2, #8",
    "    svc  #0",
    "    cmp  x0, x28",
    "    b.hs 3f",                     // read error -> code 2
    "    cbz  x0, 3f",                 // read 0 -> code 2
    "    ldr  x21, [x24]",             // x21 = direct-read word

    // ---- (2) openat("../../../../only") must SUCCEED (clamp back to /only) ----
    "    mov  x8, {nr_openat}",
    "    mov  x0, #-{at_fdcwd}",
    "    adr  x1, 11f",                // "../../../../only"
    "    mov  x2, xzr",
    "    mov  x3, xzr",
    "    svc  #0",
    "    cmp  x0, x28",
    "    b.hs 4f",                     // clamped-open failed -> code 3
    "    mov  x22, x0",

    // ---- read(fd, clamped buf, 8) ----
    "    mov  x8, {nr_read}",
    "    mov  x0, x22",
    "    mov  x1, x25",
    "    mov  x2, #8",
    "    svc  #0",
    "    cmp  x0, x28",
    "    b.hs 4f",                     // clamped-read failed -> code 3
    "    cbz  x0, 4f",
    "    ldr  x23, [x25]",             // x23 = clamped-read word

    // ---- (3) the clamped read must match the direct read (same file) ----
    "    cmp  x21, x23",
    "    b.ne 5f",                     // bytes differ -> code 4 (clamp not live)

    // ---- (4) openat("/nonesuch") must FAIL (ENOENT) ----
    "    mov  x8, {nr_openat}",
    "    mov  x0, #-{at_fdcwd}",
    "    adr  x1, 12f",                // "/nonesuch"
    "    mov  x2, xzr",
    "    mov  x3, xzr",
    "    svc  #0",
    "    cmp  x0, x28",
    "    b.lo 6f",                     // a valid fd -> phantom file -> code 5

    // ---- (5) socket(AF_INET, SOCK_DGRAM, 0) must be exactly -EPERM ----
    "    mov  x8, {nr_socket}",
    "    mov  x0, #2",                 // AF_INET
    "    mov  x1, #2",                 // SOCK_DGRAM
    "    mov  x2, xzr",                // protocol 0
    "    svc  #0",
    "    cmp  x0, x28",
    "    b.lo 7f",                     // a valid fd -> socket allowed -> code 6
    "    cmn  x0, #1",                 // -EPERM == -1 (EPERM = 1)
    "    b.ne 8f",                     // denied but wrong errno -> code 7
    "    b    18f",

    // ---- failure paths: the code only ----
    "2:  mov  x20, #1",
    "    b    18f",
    "3:  mov  x20, #2",
    "    b    18f",
    "4:  mov  x20, #3",
    "    b    18f",
    "5:  mov  x20, #4",
    "    b    18f",
    "6:  mov  x20, #5",
    "    b    18f",
    "7:  mov  x20, #6",
    "    b    18f",
    "8:  mov  x20, #7",

    // ---- report magic + code + the read word (debug), then exit_group(0) ----
    "18: LOAD64 x10, {magic}",
    "    str  x10, [x19]",
    "    str  x20, [x19, #8]",
    "    str  x21, [x19, #16]",
    "    mov  x8, {nr_exit_group}",
    "    mov  x0, xzr",
    "    svc  #0",
    "1:  b 1b",

    // path data
    "10: .asciz \"/only\"",
    "11: .asciz \"../../../../only\"",
    "12: .asciz \"/nonesuch\"",
    result = const RESULT_VADDR,
    magic = const RESULT_MAGIC,
    direct_off = const DIRECT_BUF_OFFSET,
    clamped_off = const CLAMPED_BUF_OFFSET,
    at_fdcwd = const AT_FDCWD,
    nr_openat = const nr::SYS_OPENAT,
    nr_read = const nr::SYS_READ,
    nr_socket = const nr::SYS_SOCKET,
    nr_exit_group = const nr::SYS_EXIT_GROUP,
);

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".global _start",
    ".section .text._start,\"ax\"",
    "_start:",

    // ---- (1) openat(AT_FDCWD, "/only", O_RDONLY) ----
    "    mov  rax, 257",
    "    mov  rdi, -100",              // AT_FDCWD
    "    lea  rsi, [rip + 10f]",       // "/only"
    "    xor  rdx, rdx",               // O_RDONLY
    "    xor  r10, r10",
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",// error returns are >= -4096 (unsigned)
    "    cmp  rax, rcx",
    "    jae  2f",                     // open failed -> code 1
    "    mov  r14, rax",               // r14 = fd

    // ---- read(fd, 0x6000800, 8) ----
    "    xor  rax, rax",               // read = 0
    "    mov  rdi, r14",
    "    mov  rsi, 0x6000800",
    "    mov  rdx, 8",
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",
    "    cmp  rax, rcx",
    "    jae  3f",                     // read error -> code 2
    "    test rax, rax",
    "    jz   3f",                     // read 0 -> code 2
    "    mov  r12, qword ptr [0x6000800]", // r12 = direct-read word

    // ---- (2) openat("../../../../only") must SUCCEED (clamp back to /only) ----
    "    mov  rax, 257",
    "    mov  rdi, -100",
    "    lea  rsi, [rip + 11f]",       // "../../../../only"
    "    xor  rdx, rdx",
    "    xor  r10, r10",
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",
    "    cmp  rax, rcx",
    "    jae  4f",                     // clamped-open failed -> code 3
    "    mov  r14, rax",

    // ---- read(fd, 0x6000840, 8) ----
    "    xor  rax, rax",
    "    mov  rdi, r14",
    "    mov  rsi, 0x6000840",
    "    mov  rdx, 8",
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",
    "    cmp  rax, rcx",
    "    jae  4f",                     // clamped-read failed -> code 3
    "    test rax, rax",
    "    jz   4f",
    "    mov  r13, qword ptr [0x6000840]", // r13 = clamped-read word

    // ---- (3) the clamped read must match the direct read (same file) ----
    "    cmp  r12, r13",
    "    jne  5f",                     // bytes differ -> code 4 (clamp not live)

    // ---- (4) openat("/nonesuch") must FAIL (ENOENT) ----
    "    mov  rax, 257",
    "    mov  rdi, -100",
    "    lea  rsi, [rip + 12f]",       // "/nonesuch"
    "    xor  rdx, rdx",
    "    xor  r10, r10",
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",
    "    cmp  rax, rcx",
    "    jb   6f",                     // a valid fd -> phantom file -> code 5

    // ---- (5) socket(AF_INET, SOCK_DGRAM, 0) must be exactly -EPERM ----
    "    mov  rax, 41",                // socket
    "    mov  rdi, 2",                 // AF_INET
    "    mov  rsi, 2",                 // SOCK_DGRAM
    "    xor  rdx, rdx",               // protocol 0
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",
    "    cmp  rax, rcx",
    "    jb   7f",                     // a valid fd -> socket allowed -> code 6
    "    cmp  rax, -1",                // -EPERM == -1 (EPERM = 1)
    "    jne  8f",                     // denied but wrong errno -> code 7

    // ---- success: magic + code 0 + the read word (debug) ----
    "    mov  rbx, 0x6000000",
    "    movabs rax, 0x1501A7100ADED011",
    "    mov  qword ptr [rbx], rax",
    "    mov  qword ptr [rbx + 8], 0",
    "    mov  qword ptr [rbx + 16], r12",
    "    jmp  9f",

    // ---- failure paths (magic + code) ----
    "2:  mov rbx, 0x6000000",
    "    movabs rax, 0x1501A7100ADED011",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 1",
    "    jmp 9f",
    "3:  mov rbx, 0x6000000",
    "    movabs rax, 0x1501A7100ADED011",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 2",
    "    jmp 9f",
    "4:  mov rbx, 0x6000000",
    "    movabs rax, 0x1501A7100ADED011",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 3",
    "    jmp 9f",
    "5:  mov rbx, 0x6000000",
    "    movabs rax, 0x1501A7100ADED011",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 4",
    "    jmp 9f",
    "6:  mov rbx, 0x6000000",
    "    movabs rax, 0x1501A7100ADED011",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 5",
    "    jmp 9f",
    "7:  mov rbx, 0x6000000",
    "    movabs rax, 0x1501A7100ADED011",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 6",
    "    jmp 9f",
    "8:  mov rbx, 0x6000000",
    "    movabs rax, 0x1501A7100ADED011",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 7",

    // ---- exit_group(0) ----
    "9:  mov rax, 231",
    "    xor rdi, rdi",
    "    syscall",
    "1:  jmp 1b",

    // path data
    "10: .asciz \"/only\"",
    "11: .asciz \"../../../../only\"",
    "12: .asciz \"/nonesuch\"",
);
