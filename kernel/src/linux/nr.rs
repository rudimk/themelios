//! # The Linux syscall number table, per architecture
//!
//! A compile-time selection of the active architecture's `__NR_*` values.
//!
//! ## Why this is two tables and not one shared list
//!
//! The *native* ThemeliOS ABI has one list for both architectures
//! (`arch/syscall_abi.rs`), because we chose those numbers and chose them to match. The
//! **Linux** ABI is not ours to choose and does not match: x86_64 has its own table
//! (`arch/x86/entry/syscalls/syscall_64.tbl`) while aarch64 uses the generic one
//! (`asm-generic/unistd.h`). Of the 36 calls [`crate::linux`] implements on both,
//! **not one shares a number** — `read` is 0 against 63, `openat` 257 against 56.
//!
//! ## Both tables always compile; only one is re-exported
//!
//! The inactive table is a few dozen `pub const u64`s, so it costs nothing in the binary
//! and is type-checked either way. It is compiled unconditionally for a reason that is not
//! tidiness: **the build-time check below needs both in scope**, and a `cfg` on each module
//! would leave exactly one visible and nothing to compare against.
//!
//! That check is the obligation 8.8 recorded for this sub-phase, in those words: *"add a
//! check that the two tables actually differ. Nothing here would catch `nr/aarch64.rs`
//! being a copy of the x86_64 file, and that is the most likely way to get it wrong."* The
//! reason it has to be a build-time check rather than a careful read is `linux/fs.rs`'s
//! dispatcher, which ends in `_ => return None` meaning "not a filesystem syscall, try the
//! next dispatcher" — so a wrong number there does not fail, it quietly stops being a
//! filesystem call.
//!
//! ## Two calls exist on x86_64 only
//!
//! `SYS_OPEN` and `SYS_ARCH_PRCTL` have no `asm-generic` counterpart, so they are absent
//! from [`aarch64`] and their dispatcher arms are `#[cfg]`'d to x86_64. Neither is given a
//! sentinel value: a sentinel that cannot collide with a real number would still leave the
//! arm *reachable*, so a guest passing that value would reach the handler. See
//! [`aarch64`]'s module docs for why aarch64 has no `open` (every path syscall is an `*at`
//! form there) and no `arch_prctl` (TLS lives in `TPIDR_EL0`).

// `allow(dead_code)` on each: exactly one of these is re-exported and used, so the other
// contributes one `never used` warning per constant — 38 or 36 of them, which would be the
// large majority of either architecture's warning output and would bury the signal that
// 8.9 relied on to find `elf_trampoline` (see `linux::elf_trampoline`'s docs). Put on both
// rather than `cfg`'d onto the inactive one, so the attribute does not have to be kept in
// step with which architecture is building.
#[path = "nr/x86_64.rs"]
#[allow(dead_code)]
pub mod x86_64;

#[path = "nr/aarch64.rs"]
#[allow(dead_code)]
pub mod aarch64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

#[cfg(target_arch = "aarch64")]
pub use aarch64::*;

/// The two tables must not be the same table.
///
/// Catches `nr/aarch64.rs` having been copied from `nr/x86_64.rs`, which is the likeliest
/// way to get this wrong and would otherwise be silent. Anchors rather than an exhaustive
/// comparison because a `const` context cannot loop over names — and anchors suffice here
/// precisely because **none** of the 36 shared calls agrees between the two tables, so a
/// copied file fails on the first of these rather than needing all of them.
///
/// What this does *not* catch is a single mistyped value, which no assertion written from
/// the same source could. That is what generating both tables mechanically from their
/// upstream headers is for; see each table's provenance note.
const _: () = {
    assert!(
        x86_64::SYS_OPENAT != aarch64::SYS_OPENAT,
        "nr/aarch64.rs looks like a copy of nr/x86_64.rs: openat must be 257 on x86_64 \
         and 56 on aarch64"
    );
    assert!(x86_64::SYS_READ != aarch64::SYS_READ);
    assert!(x86_64::SYS_WRITE != aarch64::SYS_WRITE);
    assert!(x86_64::SYS_EXIT != aarch64::SYS_EXIT);
    assert!(x86_64::SYS_CLONE != aarch64::SYS_CLONE);
    assert!(x86_64::SYS_MMAP != aarch64::SYS_MMAP);
};

/// The values the plan's grounding section verified by hand against
/// `include/uapi/asm-generic/unistd.h`, pinned so the table cannot drift from them.
///
/// Fourteen of the thirty-six, and all fourteen agreed with the header when it was fetched
/// and parsed for 8.9. Keeping them as assertions rather than as a comment is the
/// difference between a record that the check happened and a check that still runs.
const _: () = {
    assert!(aarch64::SYS_EXIT == 93);
    assert!(aarch64::SYS_EXIT_GROUP == 94);
    assert!(aarch64::SYS_CLONE == 220);
    assert!(aarch64::SYS_FUTEX == 98);
    assert!(aarch64::SYS_OPENAT == 56);
    assert!(aarch64::SYS_WRITE == 64);
    assert!(aarch64::SYS_WRITEV == 66);
    assert!(aarch64::SYS_MMAP == 222);
    assert!(aarch64::SYS_BRK == 214);
    assert!(aarch64::SYS_IOCTL == 29);
    assert!(aarch64::SYS_CLOCK_GETTIME == 113);
    assert!(aarch64::SYS_GETRANDOM == 278);
    assert!(aarch64::SYS_SET_TID_ADDRESS == 96);
    assert!(aarch64::SYS_GETTID == 178);
};

/// `fstat` and `lseek` **do** exist in the generic table, contrary to a note 8.8 left here.
///
/// That note told this sub-phase that "`open`, `fstat` and `lseek` do not exist in the
/// generic table at all". Only `open` does not. It conflated the plan's accurate *"no bare
/// `stat` (only `fstat`=80, `fstatat`=79)"* with "no `fstat`", and acting on it would have
/// dropped two implemented calls from the aarch64 table — silently, for the
/// `_ => return None` reason above.
///
/// Pinned as assertions rather than corrected in prose alone, so the claim is checked
/// rather than merely restated.
const _: () = {
    assert!(aarch64::SYS_FSTAT == 80);
    assert!(aarch64::SYS_LSEEK == 62);
    assert!(aarch64::SYS_NEWFSTATAT == 79);
};
