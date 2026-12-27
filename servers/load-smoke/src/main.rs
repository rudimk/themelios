//! Load-generating container payload for `cargo xtask bench`.
//!
//! The other smoke binaries each prove that something works. This one gives the kernel a fixed
//! amount of work, so that the IPC messages, system calls and frames it costs can be counted.
//! `argv[1]` names the load:
//!
//! | `argv[1]`  | what it does                                                             |
//! |------------|--------------------------------------------------------------------------|
//! | `memory`   | takes 1 MiB from `brk` and 1 MiB from `mmap`, writes and checks all of it |
//! | `files`    | writes a 64 KiB file in 4 KiB pieces, then reads it back and checks it    |
//! | `together` | fills memory, gives up the CPU many times, then checks nothing changed    |
//!
//! `together` is meant to run in several containers at once. All of them use the same
//! addresses, and each writes a pattern made from `argv[2]`, so one that could see another's
//! memory would find the wrong pattern.
//!
//! Every loop has a fixed count and nothing depends on time, because a load that varied by
//! itself could not show a change in the kernel. The exit status is [`EXIT_OK`], or the number
//! of the first check that failed.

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

/// Exit status when every check held. Not 0, which is also what an exit path that lost the
/// status would report. `kernel/src/bench.rs` expects this value.
const EXIT_OK: u64 = 42;
/// Exit status for a missing or unknown `argv[1]`.
const EXIT_UNKNOWN_MODE: u64 = 64;

/// Bytes the `memory` load takes from each of `brk` and `mmap`.
const MEMORY_BYTES: u64 = 1024 * 1024;
/// Bytes per read or write in the `files` load.
const CHUNK: usize = 4096;
/// Number of [`CHUNK`]s in the file.
const CHUNKS: u64 = 16;
/// Times the `together` load gives up the CPU.
const YIELDS: u64 = 50;

/// The buffer for the `files` load. Static, because the stack is only a few pages.
static mut BUFFER: [u8; CHUNK] = [0; CHUNK];

/// A panic ends the process with a status of its own, so that it cannot hang a benchmark.
#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(99)
}

/// Make one Linux syscall with up to four arguments. The fifth and sixth are -1 and 0, which
/// is what an anonymous `mmap` passes for its file and offset.
fn syscall(nr: u64, a: [u64; 4]) -> u64 {
    let ret: u64;
    // SAFETY: the Linux syscall ABI of each architecture. Every pointer passed by the callers
    // below is valid for the length given with it.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("syscall", inlateout("rax") nr => ret, in("rdi") a[0], in("rsi") a[1],
            in("rdx") a[2], in("r10") a[3], in("r8") u64::MAX, in("r9") 0u64,
            lateout("rcx") _, lateout("r11") _);
    }
    // SAFETY: as above.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("svc #0", in("x8") nr, inlateout("x0") a[0] => ret, in("x1") a[1],
            in("x2") a[2], in("x3") a[3], in("x4") u64::MAX, in("x5") 0u64);
    }
    ret
}

/// End the process with `status`.
fn exit(status: u64) -> ! {
    loop {
        syscall(nr::SYS_EXIT_GROUP, [status, 0, 0, 0]);
    }
}

/// Fill `bytes` of memory at `start` with values made from the address and `seed`.
fn fill(start: u64, bytes: u64, seed: u64) {
    for at in (start..start + bytes).step_by(8) {
        // SAFETY: the callers pass memory the kernel has just granted.
        unsafe { (at as *mut u64).write_volatile(at ^ seed) };
    }
}

/// Whether the memory still holds what [`fill`] wrote.
fn intact(start: u64, bytes: u64, seed: u64) -> bool {
    // SAFETY: as in `fill`.
    (start..start + bytes).step_by(8).all(|at| unsafe { (at as *const u64).read_volatile() } == at ^ seed)
}

/// Take `bytes` of zeroed memory from `mmap`, or `None` if the kernel refuses.
fn map(bytes: u64) -> Option<u64> {
    // `PROT_READ | PROT_WRITE`, `MAP_PRIVATE | MAP_ANONYMOUS`.
    let at = syscall(nr::SYS_MMAP, [0, bytes, 3, 0x22]);
    // Errors are the last 4095 values.
    (at < -4095i64 as u64).then_some(at)
}

/// The `memory` load.
fn memory() -> u64 {
    let heap = syscall(nr::SYS_BRK, [0; 4]);
    if syscall(nr::SYS_BRK, [heap + MEMORY_BYTES, 0, 0, 0]) != heap + MEMORY_BYTES {
        return 1;
    }
    let Some(mapped) = map(MEMORY_BYTES) else { return 2 };
    fill(heap, MEMORY_BYTES, 1);
    fill(mapped, MEMORY_BYTES, 2);
    // Checked only after both are written, so two ranges sharing a frame would show.
    if !intact(heap, MEMORY_BYTES, 1) {
        return 3;
    }
    if !intact(mapped, MEMORY_BYTES, 2) {
        return 4;
    }
    EXIT_OK
}

/// The `files` load.
fn files() -> u64 {
    /// `AT_FDCWD`.
    const CWD: u64 = -100i64 as u64;
    /// `O_RDWR | O_CREAT`.
    const FLAGS: u64 = 0o102;
    let buffer = &raw mut BUFFER as u64;

    let fd = syscall(nr::SYS_OPENAT, [CWD, c"/load.bin".as_ptr() as u64, FLAGS, 0o644]);
    if fd > 1024 {
        return 1;
    }
    for chunk in 0..CHUNKS {
        fill(buffer, CHUNK as u64, chunk);
        if syscall(nr::SYS_WRITE, [fd, buffer, CHUNK as u64, 0]) != CHUNK as u64 {
            return 2;
        }
    }
    if syscall(nr::SYS_LSEEK, [fd, 0, 0, 0]) != 0 {
        return 3;
    }
    for chunk in 0..CHUNKS {
        fill(buffer, CHUNK as u64, u64::MAX);
        if syscall(nr::SYS_READ, [fd, buffer, CHUNK as u64, 0]) != CHUNK as u64 {
            return 4;
        }
        if !intact(buffer, CHUNK as u64, chunk) {
            return 5;
        }
    }
    if syscall(nr::SYS_CLOSE, [fd, 0, 0, 0]) != 0 {
        return 6;
    }
    EXIT_OK
}

/// The `together` load. `seed` is what sets this container apart from the others.
fn together(seed: u64) -> u64 {
    const BYTES: u64 = 64 * 1024;
    let Some(mapped) = map(BYTES) else { return 1 };
    fill(mapped, BYTES, seed);
    for _ in 0..YIELDS {
        syscall(nr::SYS_SCHED_YIELD, [0; 4]);
    }
    if !intact(mapped, BYTES, seed) {
        return 2;
    }
    EXIT_OK
}

/// Pick the load from the arguments, run it and exit. Called from `_start` with the initial
/// stack pointer, where the kernel's loader puts `argc` and then the argument pointers.
///
/// Only the first letter of `argv[1]` is looked at. Comparing whole strings needs `memcmp`,
/// which this crate does not link.
///
/// # Safety
///
/// `sp` must be the stack pointer the kernel entered `_start` with.
#[no_mangle]
unsafe extern "C" fn run(sp: *const u64) -> ! {
    // SAFETY: the loader puts `argc` at `sp`, followed by that many pointers to strings
    // ending in NUL, so each has at least one byte.
    let first_byte = |i: u64| unsafe {
        if i < *sp { *(*sp.add(1 + i as usize) as *const u8) } else { 0 }
    };
    exit(match first_byte(1) {
        b'm' => memory(),
        b'f' => files(),
        b't' => together(first_byte(2) as u64),
        _ => EXIT_UNKNOWN_MODE,
    })
}

// The stack pointer is 16-byte aligned on entry, as both ABIs require for the call.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".global _start",
    ".section .text._start,\"ax\"",
    "_start:",
    "    mov  rdi, rsp",
    "    call {run}",
    run = sym run,
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".global _start",
    ".section .text._start,\"ax\"",
    "_start:",
    "    mov  x0, sp",
    "    bl   {run}",
    run = sym run,
);
