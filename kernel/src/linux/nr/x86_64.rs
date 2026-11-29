//! # Linux syscall numbers — x86_64
//!
//! The `__NR_*` values from Linux's `arch/x86/entry/syscalls/syscall_64.tbl`, for the
//! subset [`crate::linux`] implements. This is the table an x86_64 ELF binary's `syscall`
//! instruction indexes into, and it is **not** the ThemeliOS native ABI (that one is in
//! `arch/syscall_abi.rs`, shares one list across both architectures, and is unrelated to
//! these numbers).
//!
//! ## Why it is a file of its own (Phase 8.8)
//!
//! Until 8.8 these lived in two places and in two forms: 27 named constants at the top of
//! `linux/syscall.rs`, and **twelve bare numeric literals** as match arms in
//! `linux/fs.rs`, identified only by a trailing comment. Both were x86_64 numbers with
//! nothing saying so.
//!
//! That blocks 8.9, because aarch64's Linux numbers are a different table entirely
//! (`asm-generic/unistd.h`: `openat` is 56 there, not 257), so the personality needs two
//! tables selected by architecture rather than one set of literals. Splitting them out is
//! the whole of this sub-phase's purpose; 8.9 adds `nr/aarch64.rs` beside this file.
//!
//! ## The bare literals were the dangerous half
//!
//! A wrong *named* constant tends to break loudly. A wrong literal in `fs.rs` does not:
//! its dispatcher ends in `_ => return None`, which means "not a filesystem syscall, try
//! the next dispatcher" — so a mistyped number silently stops being a filesystem call and
//! falls through to the general dispatcher, which does not implement it either. The
//! failure surfaces as a guest misbehaving, not as a kernel error.
//!
//! So this file was **generated from the previous definitions**, not retyped, and the
//! values were then cross-checked against the published x86_64 table. Both checks are
//! recorded in the commit that added it.

/// `read` (from fs.rs).
pub const SYS_READ: u64 = 0;

/// `write` (from fs.rs).
pub const SYS_WRITE: u64 = 1;

/// `open` (from fs.rs).
pub const SYS_OPEN: u64 = 2;

/// `close` (from syscall.rs).
pub const SYS_CLOSE: u64 = 3;

/// `fstat` (from fs.rs).
pub const SYS_FSTAT: u64 = 5;

/// `lseek` (from fs.rs).
pub const SYS_LSEEK: u64 = 8;

/// `mmap` (from syscall.rs).
pub const SYS_MMAP: u64 = 9;

/// `mprotect` (from syscall.rs).
pub const SYS_MPROTECT: u64 = 10;

/// `munmap` (from syscall.rs).
pub const SYS_MUNMAP: u64 = 11;

/// `brk` (from syscall.rs).
pub const SYS_BRK: u64 = 12;

/// `rt_sigaction` (from syscall.rs).
pub const SYS_RT_SIGACTION: u64 = 13;

/// `rt_sigprocmask` (from syscall.rs).
pub const SYS_RT_SIGPROCMASK: u64 = 14;

/// `ioctl` (from syscall.rs).
pub const SYS_IOCTL: u64 = 16;

/// `writev` (from syscall.rs).
pub const SYS_WRITEV: u64 = 20;

/// `sched_yield` (from syscall.rs).
pub const SYS_SCHED_YIELD: u64 = 24;

/// `getpid` (from syscall.rs).
pub const SYS_GETPID: u64 = 39;

/// `socket` (from syscall.rs).
pub const SYS_SOCKET: u64 = 41;

/// `clone` (from syscall.rs).
pub const SYS_CLONE: u64 = 56;

/// `exit` (from syscall.rs).
pub const SYS_EXIT: u64 = 60;

/// `wait4` (from syscall.rs).
pub const SYS_WAIT4: u64 = 61;

/// `kill` (from syscall.rs).
pub const SYS_KILL: u64 = 62;

/// `getcwd` (from fs.rs).
pub const SYS_GETCWD: u64 = 79;

/// `chdir` (from fs.rs).
pub const SYS_CHDIR: u64 = 80;

/// `getuid` (from syscall.rs).
pub const SYS_GETUID: u64 = 102;

/// `getgid` (from syscall.rs).
pub const SYS_GETGID: u64 = 104;

/// `geteuid` (from syscall.rs).
pub const SYS_GETEUID: u64 = 107;

/// `getegid` (from syscall.rs).
pub const SYS_GETEGID: u64 = 108;

/// `arch_prctl` (from syscall.rs).
pub const SYS_ARCH_PRCTL: u64 = 158;

/// `gettid` (from syscall.rs).
pub const SYS_GETTID: u64 = 186;

/// `futex` (from syscall.rs).
pub const SYS_FUTEX: u64 = 202;

/// `getdents64` (from fs.rs).
pub const SYS_GETDENTS64: u64 = 217;

/// `set_tid_address` (from syscall.rs).
pub const SYS_SET_TID_ADDRESS: u64 = 218;

/// `clock_gettime` (from syscall.rs).
pub const SYS_CLOCK_GETTIME: u64 = 228;

/// `exit_group` (from syscall.rs).
pub const SYS_EXIT_GROUP: u64 = 231;

/// `openat` (from fs.rs).
pub const SYS_OPENAT: u64 = 257;

/// `newfstatat` (from fs.rs).
pub const SYS_NEWFSTATAT: u64 = 262;

/// `readlinkat` (from fs.rs).
pub const SYS_READLINKAT: u64 = 267;

/// `getrandom` (from syscall.rs).
pub const SYS_GETRANDOM: u64 = 318;
