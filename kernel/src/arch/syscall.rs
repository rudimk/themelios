//! # `arch::syscall` — architecture-neutral syscall frame and user-memory access
//!
//! The seam that lets the Linux personality ([`crate::linux`]) and anything else handling
//! a syscall compile without naming an architecture. Like [`crate::arch::irq`] and the
//! other facades, this is a `pub use` re-export of the active arch's implementation — no
//! runtime dispatch, identical codegen to calling through directly.
//!
//! ## What this facade is for, concretely
//!
//! Before it existed, `linux/fs.rs`, `linux/syscall.rs` and `linux/thread.rs` opened with
//! `use crate::arch::x86_64::syscall::{...}` and then named x86 registers at **76 call
//! sites** (`frame.rdi`, `frame.rax`, `frame.r10`). That is why `mod linux` was
//! `#[cfg(target_arch = "x86_64")]` in its entirety, and why a test as portable as
//! `test_path_resolve` — ten cases of pure string logic over `resolve_path` — was skipped
//! on aarch64.
//!
//! ## The abstraction is *positional*, not register-named
//!
//! The important design point. The Linux syscall ABI is a syscall number plus arguments
//! at positions 0-5; which register carries each position is per-architecture and of no
//! interest to a caller implementing `openat`. So [`SyscallFrame`] exposes `nr()`,
//! `arg0()`-`arg5()`, `set_ret()`/`ret_mut()` and `user_pc()`, and each architecture maps
//! those onto its own registers:
//!
//! | position | x86_64 | aarch64 |
//! |---|---|---|
//! | number | `rax` | `x8` |
//! | 0-5 | `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9` | `x0`-`x5` |
//! | return | `rax` | `x0` |
//! | user PC | `rcx` | `ELR_EL1` |
//!
//! Three asymmetries the table hides, all of which the positional API exists to contain:
//!
//! 1. x86 uses **`r10` for position 3, not `rcx`**, because the `syscall` instruction
//!    clobbers `rcx` with the return address.
//! 2. On x86 the number and the return value **share `rax`**, so writing the return before
//!    reading the number loses the number. On aarch64 they are separate registers.
//! 3. **And the mirror image, which matters just as much:** on aarch64 the return value and
//!    *argument 0* share `x0`, so writing the return before reading `arg0()` loses the
//!    argument. On x86 they are separate.
//!
//! An earlier version of this note gave only the first two and described aarch64 as the
//! safe case, which is exactly half a rule — each architecture has an aliasing pair, just a
//! different one. The portable discipline that satisfies both: **read every input you need
//! (`nr` and all arguments) before writing the return.** Both aliases are then unreachable.
//!
//! ## `clone` is the counter-example worth knowing about
//!
//! The claim above is that which register carries a position is per-architecture and of no
//! interest to the caller. That holds for the *registers* and not for every syscall's
//! *positions*: Linux's `clone` swaps positions 3 and 4 between architectures (arm64
//! selects `CLONE_BACKWARDS`, giving `(flags, newsp, parent_tid, tls, child_tid)`, where
//! x86_64 has `(flags, newsp, parent_tid, child_tid, tls)`). A positional facade cannot
//! fix that and does not try to; see the note in [`crate::linux::thread`].
//!
//! ## User-memory access IS portable as of 8.6 — and the history is the point
//!
//! [`copy_from_user`], [`copy_to_user`] and [`user_range_ok`] are re-exported here for
//! both architectures. They are not a facade: there is **one** implementation, in
//! [`crate::arch::uaccess`], which this module merely re-exports so the 21 call sites in
//! [`crate::linux`] keep the import they already had.
//!
//! The note this section used to carry is kept verbatim below, because the gap it
//! describes is what made the merge necessary rather than merely tidy, and because the
//! shape of the mistake recurs. Read it before changing anything here.
//!
//! The consumer it said to wait for arrived one sub-phase later than predicted, with the
//! *filesystem* syscalls in 8.6
//! rather than the servers in 8.5, and the consumer did the job a consumer is supposed
//! to do: it made the difference load-bearing. Had 8.6 ported `dispatch_fs_syscall` to
//! the aarch64 pair as it stood — same spelling, compiles, tests pass — ring 3 would
//! have gained a one-syscall node halt, because a bounds-only check admits an unmapped
//! pointer and the ensuing data abort is fatal under the Phase 7.2 handler. The thing
//! that prevented it was this section saying plainly that the two were not equivalent.
//!
//! One half of the old note still stands and has moved rather than been resolved: there
//! is still no exception table, so a user copy that faults is still fatal on aarch64.
//! The merge gave both architectures the *check*; neither has the *fixup*. See
//! [`crate::arch::uaccess`] for the narrow statement of what is now guaranteed.
//!
//! ## The superseded note, verbatim
//!
//! [`copy_from_user`] and [`copy_to_user`] are re-exported **on x86_64 only**. An earlier
//! version of this file re-exported an aarch64 pair under the same names and claimed the
//! facade "flattens that difference away". It does not: the two are unrelated functions
//! that happen to share a spelling.
//!
//! | | x86_64 | aarch64 |
//! |---|---|---|
//! | `copy_from_user` | `(uptr: u64, len: usize) -> Option<Vec<u8>>`, safe | `(dst: &mut [u8], src: u64) -> Result<(), UserCopyError>`, **`unsafe`** |
//! | `copy_to_user` | `(uptr, &[u8]) -> bool`, safe | `(dst, &[u8]) -> Result<…>`, **`unsafe`** |
//! | `user_range_ok` | bounds check **plus a page-table walk proving every page is mapped** | bounds check only |
//!
//! Different arity, argument order, return type, and safety — and, worst of the four, a
//! different *security guarantee*: x86's `user_range_ok` proves the range is mapped, while
//! aarch64's own docs say "a validated range is not a mapped range". None of the 21 call
//! sites in [`crate::linux`] would compile against the aarch64 shape, so the collision was
//! never going to be discovered by building.
//!
//! Unifying them is real work — aarch64 needs the exception table it does not have before
//! it can offer x86's mapped-range guarantee — and it wants a live consumer to design
//! against. That arrives with the ring-3 servers in 8.5. Until then a portable user-copy
//! **does not exist**, and a module named `arch::syscall` claiming otherwise is worse than
//! its absence: aarch64 code that needs these reaches for
//! [`crate::arch::aarch64::uaccess`] by name and is thereby reminded that it is using the
//! architecture-specific one.
//!
//! *(End of the superseded note. Its final instruction is now inverted: code wanting a
//! user copy uses [`crate::arch::uaccess`], and what remains in
//! [`crate::arch::aarch64::uaccess`] is the deliberately weaker bounds-only pair, under
//! names that say so, for the bare-EL0 self-tests that run with no process attached.)*

/// The ThemeliOS native syscall numbers — **one list, every consumer**.
///
/// The list itself lives in `syscall_abi.rs`, as a file with no crate references, because
/// `servers/libthemelios` is a separate cargo workspace and includes the same file by
/// `#[path]`. Putting the constants here instead would mean two lists and a checker between
/// them, which is what 8.5b's first attempt did — and a review then showed the checker
/// covered only the kernel's half. See that file's module docs for the history.
///
/// The aarch64 EL0 test syscalls live in a reserved high range well clear of these; see
/// `arch::aarch64::syscall::nr`.
#[path = "syscall_abi.rs"]
mod syscall_abi;
pub use syscall_abi::abi;

// The x86 dispatcher keeps its own copies of these constants — they are referenced in
// dozens of places there and renaming them all would be churn for its own sake. What must
// never happen is the two lists drifting, so every one of them is pinned here. A mismatch
// is a build failure on amd64, not a runtime surprise in ring 3 on one architecture.
#[cfg(target_arch = "x86_64")]
mod abi_matches_x86 {
    use super::abi;
    use crate::arch::x86_64::syscall as x86;

    const _: () = assert!(abi::SYS_NULL == x86::SYS_NULL);
    const _: () = assert!(abi::SYS_SEND == x86::SYS_SEND);
    const _: () = assert!(abi::SYS_RECEIVE == x86::SYS_RECEIVE);
    const _: () = assert!(abi::SYS_CALL == x86::SYS_CALL);
    const _: () = assert!(abi::SYS_REPLY == x86::SYS_REPLY);
    const _: () = assert!(abi::SYS_YIELD == x86::SYS_YIELD);
    const _: () = assert!(abi::SYS_EXIT == x86::SYS_EXIT);
    const _: () = assert!(abi::SYS_DEBUG_PRINT == x86::SYS_DEBUG_PRINT);
    const _: () = assert!(abi::SYS_OPEN == x86::SYS_OPEN);
    const _: () = assert!(abi::SYS_READ_FILE == x86::SYS_READ_FILE);
    const _: () = assert!(abi::SYS_WRITE_FILE == x86::SYS_WRITE_FILE);
    const _: () = assert!(abi::SYS_CLOSE == x86::SYS_CLOSE);
    const _: () = assert!(abi::SYS_STAT == x86::SYS_STAT);
    const _: () = assert!(abi::SYS_READDIR == x86::SYS_READDIR);
    const _: () = assert!(abi::SYS_UPTIME_MS == x86::SYS_UPTIME_MS);
    const _: () = assert!(abi::SYS_SOCKET == x86::SYS_SOCKET);
    const _: () = assert!(abi::SYS_BIND == x86::SYS_BIND);
    const _: () = assert!(abi::SYS_SENDTO == x86::SYS_SENDTO);
    const _: () = assert!(abi::SYS_RECVFROM == x86::SYS_RECVFROM);
    const _: () = assert!(abi::SYS_SOCKET_CLOSE == x86::SYS_SOCKET_CLOSE);
    const _: () = assert!(abi::SYS_TRY_RECEIVE == x86::SYS_TRY_RECEIVE);
    const _: () = assert!(abi::SYS_CONNECT == x86::SYS_CONNECT);
    const _: () = assert!(abi::SYS_LISTEN == x86::SYS_LISTEN);
    const _: () = assert!(abi::SYS_ACCEPT == x86::SYS_ACCEPT);
    const _: () = assert!(abi::SYS_TCP_SEND == x86::SYS_TCP_SEND);
    const _: () = assert!(abi::SYS_TCP_RECV == x86::SYS_TCP_RECV);
    const _: () = assert!(abi::SYS_MGMT == x86::SYS_MGMT);
}

#[cfg(target_arch = "x86_64")]
pub use crate::arch::x86_64::syscall::SyscallFrame;

// Unused on aarch64 today, and the `allow` is load-bearing rather than cosmetic — but not
// for the reason a first draft of this comment gave, which claimed `dispatch` consumes it
// through here. It does not: `dispatch` names the type from its own module. Nothing on
// this architecture goes through the facade yet, because its only consumer (`mod linux`)
// is x86-gated on the syscall-number table and its VFS dependencies, not merely on
// register names.
//
// So this re-export is a declaration of intent that 8.5 will use. What keeps the *aarch64
// mapping* honest in the meantime is not this line but `dispatch` routing the live syscall
// path through all ten accessors, each of which the EL0 self-test now fails on if mutated.
#[cfg(target_arch = "aarch64")]
#[allow(unused_imports)]
pub use crate::arch::aarch64::syscall::SyscallFrame;

// Both architectures, since 8.6 — see the "User-memory access" section above, which this
// line is the resolution of. `pub(crate)` because that is the visibility of the
// underlying items, and because the last thing a user-memory chokepoint should become is
// part of a public API surface.
//
// Re-exported through this module purely so the 21 call sites in `crate::linux` keep the
// import they already have; the implementation lives in `crate::arch::uaccess` and is not
// per-architecture at all.
//
// `FS_MAX_XFER` rides along for the same reason: `fs::syscall` needs it and reaching it
// through the facade keeps that module free of any `arch::` path but this one.
pub(crate) use crate::arch::uaccess::{
    copy_from_user, copy_to_user, user_range_ok, FS_MAX_XFER,
};

// Added in 8.8, so `crate::linux` can leave a no-return syscall path without naming an
// architecture. It was calling `arch::x86_64::cpu::swapgs` directly from two sites in
// `linux/thread.rs` — the last direct arch reference in that module, and the one that
// would otherwise have forced 8.9 to touch amd64 inside a sub-phase that is supposed to be
// aarch64-only. See each architecture's implementation; the aarch64 one is deliberately
// empty and explains why.
#[cfg(target_arch = "x86_64")]
pub(crate) use crate::arch::x86_64::syscall::unwind_entry_state;
#[cfg(target_arch = "aarch64")]
#[allow(unused_imports)]
pub(crate) use crate::arch::aarch64::syscall::unwind_entry_state;
