//! # Linux syscall numbers — aarch64 (the `asm-generic` table)
//!
//! The `__NR_*` values from `include/uapi/asm-generic/unistd.h`, which aarch64 uses
//! unmodified. This is a **different table**, not a variation on x86_64's: of the 36 calls
//! [`crate::linux`] implements on both architectures, **not one shares a number** — not
//! even `read`, which is 63 here and 0 there. `openat` is 56 against 257.
//!
//! That total disagreement is worth stating because it makes one mistake cheap to catch
//! and another expensive: a table accidentally copied from `nr/x86_64.rs` would be wrong
//! in all 36 places, which `nr.rs` now asserts against at build time. A table with *one*
//! number mistyped would be wrong in one place and silent.
//!
//! ## Provenance, because a wrong number here fails silently
//!
//! `linux/fs.rs`'s dispatcher ends in `_ => return None`, meaning "not a filesystem
//! syscall, try the next dispatcher" — so a wrong value does not raise an error, it
//! quietly stops being a filesystem call. The same shape made the bare literals this
//! table replaced the hazardous half of 8.8.
//!
//! So these were **not typed from memory**. The header was fetched from upstream Linux and
//! every name resolved out of it mechanically, including the `__NR3264_*` indirection that
//! `mmap`, `fstat` and `lseek` reach their values through. 36 of the 38 names in
//! `nr/x86_64.rs` resolved; the two that did not are discussed below. The plan's grounding
//! section had independently verified 14 of the 36 by hand, and the header agreed with all
//! fourteen.
//!
//! ## The two calls that do not exist here
//!
//! **`open` is absent** — the `asm-generic` table has only `openat`. This is not an
//! oversight in the list: aarch64 dropped every path syscall in favour of its `*at` form
//! (no `unlink`, `mkdir`, `readlink`, `chmod`, `access`, `rename`, `link`, and no bare
//! `stat`), and every one of those is a path-clamping entry point for the container
//! rootfs. `fs.rs`'s `SYS_OPEN` arm is therefore `#[cfg]`'d to x86_64 rather than given a
//! sentinel value: a sentinel that cannot collide with a real number (`u64::MAX`, say)
//! would still leave the arm *reachable*, so a guest passing that value would reach
//! `sys_openat`. A `cfg` costs two lines and leaves no such hole.
//!
//! **`arch_prctl` is absent**, and that one is not merely renamed — it is the x86 TLS
//! mechanism. aarch64 keeps the thread pointer in `TPIDR_EL0` (Phase 8.4 plumbed it per
//! task), which userspace reaches two ways: `clone`'s `tls` argument for a new thread, and
//! a plain `msr` for itself, because **`TPIDR_EL0` is RW at EL0**. That second way is the
//! real reason there is no syscall here: on x86 `FS_BASE` cannot be written from ring 3
//! without `CR4.FSGSBASE`, so a syscall is the only route and `arch_prctl` is it.
//! `syscall.rs`'s arm is `#[cfg]`'d for the same reason as `SYS_OPEN`'s.
//!
//! A register userspace can write is one the kernel cannot treat its own copy of as
//! authoritative — but on this kernel nothing more is needed, because the exception entry
//! and exit stubs carry `TPIDR_EL0` in the interrupted task's own frame. 8.9 added a save
//! to the context switch on the assumption that it was required, mutation-tested it, found
//! the suite unaffected, and removed it. See `arch::aarch64::exceptions::ExceptionFrame`.
//!
//! ## One correction to 8.8
//!
//! `nr.rs` recorded a note for this sub-phase claiming that "`open`, `fstat` and `lseek`
//! do not exist in the generic table at all". **Only `open` does not.** `fstat` is 80 and
//! `lseek` is 62, both reached through `__NR3264_*`. That note conflated the plan's
//! accurate "no bare `stat` (only `fstat`=80, `fstatat`=79)" with "no `fstat`", and had it
//! been acted on, two implemented calls would have been dropped from this table — exactly
//! the silent failure described above. It is corrected in `nr.rs`.

/// `getcwd`.
pub const SYS_GETCWD: u64 = 17; // x86_64: 79

/// `ioctl`.
pub const SYS_IOCTL: u64 = 29; // x86_64: 16

/// `chdir`.
pub const SYS_CHDIR: u64 = 49; // x86_64: 80

/// `openat`.
pub const SYS_OPENAT: u64 = 56; // x86_64: 257

/// `close`.
pub const SYS_CLOSE: u64 = 57; // x86_64: 3

/// `getdents64`.
pub const SYS_GETDENTS64: u64 = 61; // x86_64: 217

/// `lseek`.
pub const SYS_LSEEK: u64 = 62; // x86_64: 8

/// `read`.
pub const SYS_READ: u64 = 63; // x86_64: 0

/// `write`.
pub const SYS_WRITE: u64 = 64; // x86_64: 1

/// `writev`.
pub const SYS_WRITEV: u64 = 66; // x86_64: 20

/// `readlinkat`.
pub const SYS_READLINKAT: u64 = 78; // x86_64: 267

/// `newfstatat`.
pub const SYS_NEWFSTATAT: u64 = 79; // x86_64: 262

/// `fstat`.
pub const SYS_FSTAT: u64 = 80; // x86_64: 5

/// `exit`.
pub const SYS_EXIT: u64 = 93; // x86_64: 60

/// `exit_group`.
pub const SYS_EXIT_GROUP: u64 = 94; // x86_64: 231

/// `set_tid_address`.
pub const SYS_SET_TID_ADDRESS: u64 = 96; // x86_64: 218

/// `futex`.
pub const SYS_FUTEX: u64 = 98; // x86_64: 202

/// `clock_gettime`.
pub const SYS_CLOCK_GETTIME: u64 = 113; // x86_64: 228

/// `sched_yield`.
pub const SYS_SCHED_YIELD: u64 = 124; // x86_64: 24

/// `kill`.
pub const SYS_KILL: u64 = 129; // x86_64: 62

/// `rt_sigaction`.
pub const SYS_RT_SIGACTION: u64 = 134; // x86_64: 13

/// `rt_sigprocmask`.
pub const SYS_RT_SIGPROCMASK: u64 = 135; // x86_64: 14

/// `getpid`.
pub const SYS_GETPID: u64 = 172; // x86_64: 39

/// `getuid`.
pub const SYS_GETUID: u64 = 174; // x86_64: 102

/// `geteuid`.
pub const SYS_GETEUID: u64 = 175; // x86_64: 107

/// `getgid`.
pub const SYS_GETGID: u64 = 176; // x86_64: 104

/// `getegid`.
pub const SYS_GETEGID: u64 = 177; // x86_64: 108

/// `gettid`.
pub const SYS_GETTID: u64 = 178; // x86_64: 186

/// `socket`.
pub const SYS_SOCKET: u64 = 198; // x86_64: 41

/// `brk`.
pub const SYS_BRK: u64 = 214; // x86_64: 12

/// `munmap`.
pub const SYS_MUNMAP: u64 = 215; // x86_64: 11

/// `clone`.
pub const SYS_CLONE: u64 = 220; // x86_64: 56

/// `mmap`.
pub const SYS_MMAP: u64 = 222; // x86_64: 9

/// `mprotect`.
pub const SYS_MPROTECT: u64 = 226; // x86_64: 10

/// `wait4`.
pub const SYS_WAIT4: u64 = 260; // x86_64: 61

/// `getrandom`.
pub const SYS_GETRANDOM: u64 = 278; // x86_64: 318
