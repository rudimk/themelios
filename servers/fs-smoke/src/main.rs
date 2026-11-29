//! Linux filesystem-syscall smoke-test binary (Phase 5.2).
//!
//! Run with `Personality::Linux` and a container rootfs mount that has a staged
//! file `/hello.txt`. `_start`:
//!   1. `openat(AT_FDCWD, "/hello.txt", O_RDONLY)` and `read` it,
//!   2. checks `..` is clamped — `openat("../../../hello.txt")` must succeed
//!      (resolves back to `/hello.txt`), and `openat("/nope_xyz")` must fail,
//!   3. reports to the kernel-mapped result page at `0x0600_0000`:
//! ```text
//! [0x0600_0000] = RESULT_MAGIC
//! [0x0600_0008] = code  (0 = ok; 1=open, 2=read, 3=clamp, 4=phantom-file)
//! [0x0600_0010] = first 8 bytes read from /hello.txt
//! [0x0600_0018] = number of bytes read
//! ```
//! then `exit_group`. Read buffer is `0x0600_0800` (inside the result page).
//!
//! # Two architectures (Phase 8.9)
//!
//! The three checks and the four result codes are identical; the aarch64 block below
//! substitutes `nr::SYS_*` as `const` operands so its numbers come from the kernel's own
//! table, and the x86_64 block is left as it was. `servers/linux-smoke/src/main.rs`
//! records the reasoning for both halves of that.
//!
//! Worth stating because this is the crate where it matters most: `openat` is **the only**
//! path-opening syscall aarch64 has. The `asm-generic` table has no `open`, no `unlink`,
//! `mkdir`, `readlink`, `chmod`, `access`, `rename` or `link` — every path syscall is an
//! `*at` form there. Since `openat` is exactly what this smoke already drove on x86, the
//! `..`-clamping entry point it tests is the same function on both, and there is no second
//! path-clamping surface on aarch64 for a container to escape through.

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
const RESULT_MAGIC: u64 = 0xF5C0_DE55_10AD_ED55;

/// Offset into the result page used as the read buffer.
#[cfg(target_arch = "aarch64")]
const BUF_OFFSET: u64 = 0x800;

/// `AT_FDCWD`, the "relative to the current directory" dirfd. Same value on both arches.
#[cfg(target_arch = "aarch64")]
const AT_FDCWD: u64 = 100; // negated at the use site: `mov x0, #-100`

// aarch64: the same three checks in the same order, reporting the same four codes.
//
// `x19` holds the result page, `x20` the failure code, `x24` the read buffer and `x25` the
// unsigned bound Linux error returns live above (`-4096`), so the three `openat` calls and
// the four report paths are each a few lines. See `linux-smoke` for `LOAD64`.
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
    "    mov  x19, {result}",          // result page, held throughout
    "    mov  x20, xzr",               // failure code; 0 = every check passed
    "    add  x24, x19, {buf_off}",    // read buffer, inside the RW result page
    "    mov  x25, #-4096",            // error returns are >= -4096 (unsigned)
    "    mov  x22, xzr",               // bytes read, reported at +24

    // ---- openat(AT_FDCWD, "/hello.txt", O_RDONLY) ----
    "    mov  x8, {nr_openat}",
    "    mov  x0, #-{at_fdcwd}",       // AT_FDCWD
    "    adr  x1, 10f",                // "/hello.txt"
    "    mov  x2, xzr",                // O_RDONLY
    "    mov  x3, xzr",                // mode
    "    svc  #0",
    "    cmp  x0, x25",
    "    b.hs 2f",                     // open failed -> code 1
    "    mov  x21, x0",                // x21 = fd

    // ---- read(fd, buf, 64) ----
    "    mov  x8, {nr_read}",
    "    mov  x0, x21",
    "    mov  x1, x24",
    "    mov  x2, #64",
    "    svc  #0",
    "    cmp  x0, x25",
    "    b.hs 3f",                     // read error -> code 2
    "    cbz  x0, 3f",                 // read 0 -> code 2
    "    mov  x22, x0",                // x22 = bytes read

    // ---- clamp check: "../../../hello.txt" must resolve back to /hello.txt ----
    "    mov  x8, {nr_openat}",
    "    mov  x0, #-{at_fdcwd}",
    "    adr  x1, 11f",                // "../../../hello.txt"
    "    mov  x2, xzr",
    "    mov  x3, xzr",
    "    svc  #0",
    "    cmp  x0, x25",
    "    b.hs 4f",                     // clamped-open failed -> code 3

    // ---- negative check: "/nope_xyz" must FAIL (ENOENT) ----
    "    mov  x8, {nr_openat}",
    "    mov  x0, #-{at_fdcwd}",
    "    adr  x1, 12f",                // "/nope_xyz"
    "    mov  x2, xzr",
    "    mov  x3, xzr",
    "    svc  #0",
    "    cmp  x0, x25",
    "    b.lo 5f",                     // a valid fd -> phantom file -> code 4
    "    b    8f",

    // ---- failure paths: the code only ----
    "2:  mov  x20, #1",
    "    b    8f",
    "3:  mov  x20, #2",
    "    b    8f",
    "4:  mov  x20, #3",
    "    b    8f",
    "5:  mov  x20, #4",

    // ---- report magic + code + the first 8 bytes + the length, then exit_group(0) ----
    //
    // +16 and +24 are stored on every path, failures included: the kernel test reads them
    // only when the code is 0, and a branch to skip them would be two more paths to get
    // wrong for no gain.
    "8:  LOAD64 x10, {magic}",
    "    str  x10, [x19]",
    "    str  x20, [x19, #8]",
    "    ldr  x11, [x24]",             // first 8 bytes read
    "    str  x11, [x19, #16]",
    "    str  x22, [x19, #24]",
    "    mov  x8, {nr_exit_group}",
    "    mov  x0, xzr",
    "    svc  #0",
    "1:  b 1b",                        // never reached

    // path data
    "10: .asciz \"/hello.txt\"",
    "11: .asciz \"../../../hello.txt\"",
    "12: .asciz \"/nope_xyz\"",
    result = const RESULT_VADDR,
    magic = const RESULT_MAGIC,
    buf_off = const BUF_OFFSET,
    at_fdcwd = const AT_FDCWD,
    nr_openat = const nr::SYS_OPENAT,
    nr_read = const nr::SYS_READ,
    nr_exit_group = const nr::SYS_EXIT_GROUP,
);

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".global _start",
    ".section .text._start,\"ax\"",
    "_start:",

    // ---- openat(AT_FDCWD, "/hello.txt", O_RDONLY) ----
    "    mov  rax, 257",
    "    mov  rdi, -100",              // AT_FDCWD
    "    lea  rsi, [rip + 10f]",       // "/hello.txt"
    "    xor  rdx, rdx",               // O_RDONLY
    "    xor  r10, r10",               // mode
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",// error returns are >= -4096 (unsigned)
    "    cmp  rax, rcx",
    "    jae  2f",                     // open failed -> code 1
    "    mov  r14, rax",               // r14 = fd

    // ---- read(fd, 0x6000800, 64) ----
    "    xor  rax, rax",               // read = 0
    "    mov  rdi, r14",
    "    mov  rsi, 0x6000800",
    "    mov  rdx, 64",
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",
    "    cmp  rax, rcx",
    "    jae  3f",                     // read error -> code 2
    "    test rax, rax",
    "    jz   3f",                     // read 0 -> code 2
    "    mov  r13, rax",               // r13 = bytes read

    // ---- clamp check: "../../../hello.txt" must resolve back to /hello.txt ----
    "    mov  rax, 257",
    "    mov  rdi, -100",
    "    lea  rsi, [rip + 11f]",       // "../../../hello.txt"
    "    xor  rdx, rdx",
    "    xor  r10, r10",
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",
    "    cmp  rax, rcx",
    "    jae  4f",                     // clamped-open failed -> code 3

    // ---- negative check: "/nope_xyz" must FAIL (ENOENT) ----
    "    mov  rax, 257",
    "    mov  rdi, -100",
    "    lea  rsi, [rip + 12f]",       // "/nope_xyz"
    "    xor  rdx, rdx",
    "    xor  r10, r10",
    "    syscall",
    "    mov  rcx, 0xFFFFFFFFFFFFF000",
    "    cmp  rax, rcx",
    "    jb   5f",                     // a valid fd -> phantom file -> code 4

    // ---- success: magic + code 0 + first 8 bytes + length ----
    "    mov  rbx, 0x6000000",
    "    movabs rax, 0xF5C0DE5510ADED55",
    "    mov  qword ptr [rbx], rax",
    "    mov  qword ptr [rbx + 8], 0",
    "    mov  rcx, 0x6000800",
    "    mov  rax, qword ptr [rcx]",   // first 8 bytes read
    "    mov  qword ptr [rbx + 16], rax",
    "    mov  qword ptr [rbx + 24], r13",
    "    jmp  9f",

    // ---- failure paths ----
    "2:  mov rbx, 0x6000000",
    "    movabs rax, 0xF5C0DE5510ADED55",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 1",
    "    jmp 9f",
    "3:  mov rbx, 0x6000000",
    "    movabs rax, 0xF5C0DE5510ADED55",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 2",
    "    jmp 9f",
    "4:  mov rbx, 0x6000000",
    "    movabs rax, 0xF5C0DE5510ADED55",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 3",
    "    jmp 9f",
    "5:  mov rbx, 0x6000000",
    "    movabs rax, 0xF5C0DE5510ADED55",
    "    mov qword ptr [rbx], rax",
    "    mov qword ptr [rbx + 8], 4",

    // ---- exit_group(0) ----
    "9:  mov rax, 231",
    "    xor rdi, rdi",
    "    syscall",
    "1:  jmp 1b",

    // path data
    "10: .asciz \"/hello.txt\"",
    "11: .asciz \"../../../hello.txt\"",
    "12: .asciz \"/nope_xyz\"",
);
