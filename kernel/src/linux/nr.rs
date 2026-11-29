//! # The Linux syscall number table, per architecture
//!
//! A compile-time `pub use` of the active architecture's `__NR_*` values, in the same
//! shape as [`crate::arch::paging`] and the other per-arch facades — no runtime dispatch,
//! identical codegen to naming the table directly.
//!
//! ## Why this is a facade and not one shared list
//!
//! The *native* ThemeliOS ABI has one list for both architectures (`arch/syscall_abi.rs`),
//! because we chose those numbers and chose them to match. The **Linux** ABI is not ours
//! to choose and does not match: x86_64 has its own table
//! (`arch/x86/entry/syscalls/syscall_64.tbl`) while aarch64 uses the generic one
//! (`asm-generic/unistd.h`), and they disagree on nearly every value. `openat` is 257 on
//! x86_64 and 56 on aarch64; `read` happens to be 0 on both, which is exactly the kind of
//! coincidence that makes a single shared list look plausible and wrong.
//!
//! So two tables, selected here. Phase 8.8 extracted the x86_64 one; **8.9 adds
//! `nr/aarch64.rs` and the second `cfg` arm below**, and that is the only change this file
//! needs.
//!
//! ## On the single arm
//!
//! One `cfg` arm is not a decorative seam. `mod linux` is itself `#[cfg]`'d to x86_64 in
//! `main.rs`, so there is no architecture on which a second arm could compile yet, and
//! adding `nr/aarch64.rs` now would add a file nothing builds and no test can reach — the
//! inert-scaffolding mistake this kernel has been bitten by repeatedly (six unused frame
//! accessors found by a 8.4 review, `LIMINE_BRANCH` reading as a pin while being a
//! comment, `-M sbsa-ref` recommended for two phases and wired to nothing).
//!
//! What this file does buy, today, on the one architecture that builds: the numbers are in
//! one place, named, and labelled as x86_64's. Before 8.8 twelve of them were bare
//! literals in a `match` in `linux/fs.rs`, identified only by a trailing comment.

#[cfg(target_arch = "x86_64")]
#[path = "nr/x86_64.rs"]
mod table;

// 8.9 adds, beside the arm above:
//
//     #[cfg(target_arch = "aarch64")]
//     #[path = "nr/aarch64.rs"]
//     mod table;
//
// and un-gates `mod linux` in `main.rs`. Nothing else here changes.
//
// **Two things for 8.9, both learned while extracting this table.**
//
// 1. Add a check that the two tables actually *differ*. Nothing here would catch
//    `nr/aarch64.rs` being a copy of the x86_64 file, and that is the most likely way to
//    get it wrong — the result would be a kernel that rejects or misroutes every aarch64
//    binary, silently, because `fs.rs`'s dispatcher ends in `_ => return None`. A
//    `const _: () = assert!(...)` on a few values known to differ (`openat` is 257 here
//    and 56 there; `open`, `fstat` and `lseek` do not exist in the generic table at all)
//    is a real check rather than a restatement of the table. It cannot be written until
//    the second file exists, which is why it is a note and not code.
//
// 2. `SYS_ARCH_PRCTL` has no counterpart. It is the x86 TLS mechanism (`ARCH_SET_FS`
//    writing `fs_base`); aarch64 has no such syscall, because TLS lives in `TPIDR_EL0`
//    and is set through `clone`'s tls argument. So the aarch64 table will not define it
//    and `syscall.rs`'s arm for it will not compile — that arm needs a `cfg`, or the
//    aarch64 table needs an explicit "not in this ABI" sentinel. Decide which when the
//    table lands; do not reach for a sentinel value that collides with a real number.

pub use table::*;
