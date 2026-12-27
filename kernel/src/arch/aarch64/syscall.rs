//! # aarch64 syscall entry and dispatch
//!
//! The EL0 → EL1 → EL0 round trip. Userspace executes `svc #0`; the CPU vectors to slot
//! 8 (lower EL, AArch64, synchronous) where [`crate::arch::aarch64::exceptions`] has
//! already built an [`ExceptionFrame`]; this module reads the call out of that frame,
//! dispatches it, and writes the result back into the frame's `x0`.
//!
//! ## The ABI, and why `x8`
//!
//! | register | role |
//! |----------|------|
//! | `x8`     | syscall number |
//! | `x0`-`x5`| arguments |
//! | `x0`     | return value |
//!
//! Not because AAPCS64 leaves `x8` spare — it does not; `x8` is the *indirect result
//! location register*, and `x9`-`x15` are equally free. The reason is that **`x8` is what
//! Linux and `asm-generic` use for the syscall number on aarch64**, so every toolchain,
//! debugger, `strace` and libc already agrees. Picking a "cleaner" register would cost
//! that agreement for nothing. The Linux personality is a separate table layered on top of
//! this one, not a different calling convention.
//!
//! The `svc` immediate is ignored. The number lives in `x8`, uniformly.
//!
//! ## No kernel state may live in a GPR across the boundary
//!
//! 8.spike established this and it is a rule, not a caution. The exception exit stub
//! restores **all** of `x0`-`x30` from the frame, and on a lower-EL exception that frame
//! holds *EL0's* register values. So any path returning to EL1 through `eret` arrives with
//! userspace's registers in every GPR — callee-saved included — and `clobber_abi("C")`
//! cannot express that, because it covers only caller-saved registers.
//!
//! Concretely: kernel-side syscall context belongs in the task structure or in the frame.
//! Never in a register the exit path will overwrite.
//!
//! ## What this is not
//!
//! It is not the x86 `syscall`/`sysretq` path transliterated. There is no `swapgs` analog
//! here — the per-CPU block is reached through `TPIDR_EL1`, which 7.3 already rewrites on
//! every context switch — and no `MSR`-programmed entry point: the vector table is the
//! entry point, installed once in `VBAR_EL1`.

use super::exceptions::ExceptionFrame;

/// The aarch64 syscall frame — the exception frame itself, under the portable name.
///
/// A plain alias rather than a newtype, deliberately. aarch64 has no separate syscall
/// entry path to build a distinct structure on: `svc` is an exception like any other, so
/// the frame the vector stub already built *is* the syscall frame. Wrapping it would buy
/// nothing and cost a conversion at every dispatch site.
///
/// That is itself the interesting asymmetry with x86, where `syscall`/`sysretq` is a
/// separate mechanism from the IDT and needs its own naked stub and its own struct.
pub type SyscallFrame = ExceptionFrame;

/// The **positional** syscall ABI for aarch64 — the counterpart of the x86_64 impl in
/// [`crate::arch::x86_64::syscall`], reached portably through [`crate::arch::syscall`].
///
/// | position | register |
/// |---|---|
/// | number | `x8` |
/// | 0-5 | `x0`-`x5` |
/// | return | `x0` |
/// | user PC | `ELR_EL1` |
///
/// Unlike x86, the number and the return value live in **different** registers, so reading
/// the number after writing the return value still works here. Portable callers must not
/// rely on that; see [`SyscallFrame::ret_mut`]'s note on the x86 side.
impl ExceptionFrame {
    /// The syscall number the caller requested (`x8`).
    #[inline]
    pub fn nr(&self) -> u64 {
        self.x[8]
    }

    /// Argument 0 (`x0`).
    #[inline]
    pub fn arg0(&self) -> u64 {
        self.x[0]
    }
    /// Argument 1 (`x1`).
    #[inline]
    pub fn arg1(&self) -> u64 {
        self.x[1]
    }
    /// Argument 2 (`x2`).
    #[inline]
    pub fn arg2(&self) -> u64 {
        self.x[2]
    }
    /// Argument 3 (`x3`).
    #[inline]
    pub fn arg3(&self) -> u64 {
        self.x[3]
    }
    /// Argument 4 (`x4`).
    #[inline]
    pub fn arg4(&self) -> u64 {
        self.x[4]
    }
    /// Argument 5 (`x5`).
    #[inline]
    pub fn arg5(&self) -> u64 {
        self.x[5]
    }

    /// Argument 4 under the **native ThemeliOS ABI** (`x4`).
    ///
    /// Identical to [`arg4`](Self::arg4) here, and that is the whole point of it existing:
    /// aarch64 carries slots 0-5 in `x0`-`x5` for every ABI, so the native/Linux
    /// distinction simply does not arise. On x86_64 it does — native slot 4 is `r9` while
    /// Linux slot 4 is `r8`, crossed with slot 5 — so a shared dispatcher reading slot 4
    /// has to say *which* ABI it means. See the x86 counterpart's docs for the full table
    /// and for what breaks without it (`SYS_SENDTO` sending every datagram to port 0, on
    /// amd64 only).
    ///
    /// The duplication is therefore load-bearing in one direction only: this method is
    /// here so the arch-neutral caller has one spelling, not because aarch64 needs a
    /// second register. Exercised by `test_udp_echo`.
    #[inline]
    pub fn arg_native4(&self) -> u64 {
        self.x[4]
    }

    /// Argument 5 under the **native ThemeliOS ABI** (`x5`).
    ///
    /// Identical to [`arg5`](Self::arg5) here, for the same reason
    /// [`arg_native4`](Self::arg_native4) is identical to `arg4`: this architecture carries
    /// slots 0-5 in `x0`-`x5` under every ABI, so the distinction does not arise. On x86_64
    /// native slot 5 is `r8` while Linux slot 5 is `r9`.
    ///
    /// Added in 8.10 with its first consumer, `mgmt::syscall`, and not before — see the
    /// x86 counterpart for why an accessor no test can distinguish is worse than no
    /// accessor. The consumer reads the mgmt ABI's **output pointer** through this slot and
    /// its **capacity** through slot 4; `test_api_server` exercises both.
    #[inline]
    pub fn arg_native5(&self) -> u64 {
        self.x[5]
    }

    /// Set the value userspace receives back (`x0`).
    #[inline]
    pub fn set_ret(&mut self, value: u64) {
        self.x[0] = value;
    }

    /// Mutable handle on the return slot (`x0`), for callees that write it in place.
    #[inline]
    pub fn ret_mut(&mut self) -> &mut u64 {
        &mut self.x[0]
    }

    /// Write a **multi-value** return into `x0`-`x5`, in order.
    ///
    /// Three of the native ABI's calls return more than one value: `SYS_RECEIVE` hands back
    /// four message words plus a badge and a reply token, `SYS_TRY_RECEIVE` a
    /// had-a-message flag plus four words and a token, and `SYS_CALL` four reply words. x86
    /// scatters these across `rax`, `rdi`, `rsi`, `rdx`, `r8` and `r9` — an order with no
    /// logic to it beyond "the registers that were free". aarch64 has the luxury of
    /// `x0`-`x5` in sequence, so this takes a slice and writes it positionally.
    ///
    /// Taking a slice rather than offering a `set_ret_n(i, v)` is deliberate: a per-index
    /// setter invites a caller to write some slots and forget others, and a forgotten slot
    /// does not read as absent in ring 3 — it reads as whatever argument the caller passed
    /// in that register, which for `SYS_RECEIVE` means the endpoint id arriving where
    /// `words[1]` belongs. Writing the whole tuple at once makes that omission impossible
    /// to express.
    ///
    /// # Panics
    ///
    /// If `values` is longer than six. Six is the entire positional return space; a caller
    /// asking for a seventh has a bug that must not be silently truncated into a value
    /// userspace will read as data.
    #[inline]
    pub fn set_rets(&mut self, values: &[u64]) {
        assert!(
            values.len() <= 6,
            "aarch64 syscall returns are x0-x5; {} values do not fit",
            values.len()
        );
        self.x[..values.len()].copy_from_slice(values);
    }

    /// The address userspace will resume at (`ELR_EL1`).
    ///
    /// Already points *past* the `svc`, which is the opposite of `brk` — see the dispatch
    /// arm in `exceptions.rs`. So this is the resume address directly, with no adjustment,
    /// matching what x86's `rcx` holds.
    #[inline]
    pub fn user_pc(&self) -> u64 {
        self.elr
    }
}

/// **EL0 self-test syscall numbers — deliberately NOT the ABI.**
///
/// These exist to exercise the EL0 entry/exit path, the positional accessors and the
/// per-task state the scheduler restores. They are called only by hand-written assembly
/// payloads inside this kernel; no server, and nothing in `libthemelios`, ever issues one.
///
/// They live in a reserved range starting at [`TEST_BASE`], well clear of the native ABI in
/// [`crate::arch::syscall::abi`]. Until 8.5b they used the numbers **1-7**, which is to say
/// the same seven numbers the ABI assigns to `SYS_SEND` through `SYS_DEBUG_PRINT` — with
/// entirely different meanings. That was invisible while the two sets had no common caller,
/// and would have stopped being invisible the moment a ported `libthemelios::syscall::send`
/// (nr 1) reached this dispatcher and was serviced as `DEBUG_PRINT`, with an endpoint id
/// where a user pointer belongs. It would have compiled and linked cleanly.
///
/// [`ABI_MAX`] and the assertion below keep the two ranges from ever meeting again.
pub mod nr {
    /// First number in the reserved EL0-test range.
    ///
    /// `0xFF00` is MOVZ-encodable in a single instruction, which matters: every caller is a
    /// `mov x8, #N` inside a `global_asm!` payload, and a number needing a two-instruction
    /// materialisation would silently change those payloads' length and layout.
    pub const TEST_BASE: u64 = 0xFF00;

    /// Highest number the native ABI will ever use.
    ///
    /// Not merely the current maximum (26): this is the bound the test range promises to
    /// stay above, so the ABI has room to grow through 8.6-8.10 without anyone rechecking.
    pub const ABI_MAX: u64 = 0x00FF;

    const _: () = assert!(
        TEST_BASE > ABI_MAX,
        "EL0 test syscalls must not overlap the native ABI"
    );
    /// Write a string to the kernel console. `x0` = pointer, `x1` = length.
    ///
    /// Returns the number of bytes printed, or one of the error sentinels below.
    pub const DEBUG_PRINT: u64 = TEST_BASE;
    /// Record the calling task's exit code and **block the task**.
    ///
    /// Still not a full teardown — the kernel stack, address space, ASID and task slot are
    /// not reclaimed — but the task stops being schedulable, which is the part that
    /// matters in practice. Returning to a `b .` spin instead, as this did until 8.4d,
    /// cost the arm64 suite 29 seconds once three EL0 tasks had accumulated: they took
    /// three quarters of every round-robin cycle for the rest of boot, the whole suite,
    /// and the interactive shell.
    pub const EXIT: u64 = TEST_BASE + 1;
    /// Return `x0 + x1`, so a test can assert a value *derived from its arguments*
    /// rather than merely that a syscall returned.
    pub const ADD: u64 = TEST_BASE + 2;
    /// Return the sum of **all six** argument positions, written back through `ret_mut`.
    ///
    /// Exists purely to make the rest of the positional API load-bearing. A review
    /// mutation-tested all ten accessors and found six of them — `arg2`-`arg5`, `ret_mut`
    /// and `user_pc` — could be wrong on *either* architecture and still ship green;
    /// `arg4` and `arg5` and `ret_mut` were inert on both. The aarch64 build was even
    /// printing `methods arg2, arg3, arg4, arg5, ret_mut, and user_pc are never used`
    /// while a comment two files away claimed the EL0 self-test exercised them.
    ///
    /// The payload passes powers of two, so a wrong accessor changes the sum by a distinct
    /// amount rather than possibly cancelling out.
    pub const SUM6: u64 = TEST_BASE + 3;
    /// Return the caller's live `TPIDR_EL0`, read from the register.
    ///
    /// The only thing that makes per-task TLS observable. A review mutation-tested the
    /// whole `tpidr_el0` mechanism — the task field, the setter, and the `msr` on every
    /// context switch — by poisoning all three, and the entire suite still passed: nothing
    /// read the register back. The build was already saying so
    /// (`function set_task_tpidr_el0 is never used`), which is the same signal the 8.4c
    /// review caught one sub-phase earlier on the syscall accessors.
    ///
    /// Deliberately reads the **register**, not `frame.tpidr_el0`. Reading the frame would
    /// only prove the exception entry saved what the exception entry saw; reading the
    /// register proves the value the *scheduler* installed for this task is the one
    /// userspace would observe.
    pub const GETTLS: u64 = TEST_BASE + 5;

    /// Report three FPSIMD registers back to the kernel: `x0` = `d0`, `x1` = `d8`,
    /// `x2` = `d31`.
    ///
    /// The only thing that makes the per-task FPSIMD save area observable. Deleting *both*
    /// the save and the restore from the context switch left the entire suite green when
    /// 8.4e first landed them, for the plain reason that no EL0 code used FP — the same
    /// inert-mechanism pattern the 8.4c and 8.4d reviews each caught one sub-phase after
    /// the fact. The soak's two tasks now seed these registers from their own distinct TLS
    /// bases, so a missing save/restore hands one task the other's values.
    ///
    /// Three registers, spread across the range rather than adjacent, so an off-by-one in
    /// the sixteen `stp q` pairs is caught rather than landing inside the covered span.
    pub const FPCHECK: u64 = TEST_BASE + 6;

    /// Return the address userspace will resume at, via `user_pc()`.
    ///
    /// The self-test asserts the value lands inside the payload's mapped code page, which
    /// is what makes `user_pc` — otherwise unreferenced on this architecture — a checked
    /// mapping rather than a plausible-looking one.
    pub const GETPC: u64 = TEST_BASE + 4;
}

/// Error returned in `x0` for an unrecognised syscall number.
///
/// A large sentinel rather than `-1`: `-1` is a plausible *success* value for a syscall
/// that returns a signed quantity, so a test asserting "did not fail" could not tell the
/// two apart.
pub const ENOSYS: u64 = u64::MAX - 37;

// `ENOSYS_PROBE_NR` was removed in 8.10, and its own docs are why.
//
// It named a native ABI number this dispatcher still answered with `ENOSYS`, so the EL0
// IPC self-test could fold a known-unimplemented call into its rolling hash. It had to
// name a number in `dispatch_native`'s explicit `ENOSYS` arm, and it lived here beside
// that list because the two changed together: 8.6 emptied the six filesystem numbers out
// of it (and the probe went correctly red), 8.7 took ten socket numbers, and 8.10 took
// the last one, `SYS_MGMT`.
//
// With the arm empty there is nothing left to point it at, which the constant anticipated:
// *"the probe should be deleted rather than pointed at something implemented: by then
// there is no unimplemented number left to probe for, which is the point of the
// exercise."* So it is deleted, and `el0_ipc`'s expected accumulator folds one value
// fewer. **Every number in the native ABI is serviced on both architectures.**


/// A user pointer could not be accessed — [`super::uaccess`] rejected the range.
///
/// Distinct from [`ENOSYS`] deliberately. An earlier version returned `ENOSYS` for a bad
/// pointer, an over-long length, invalid UTF-8 *and* an unknown syscall number, which left
/// a caller unable to distinguish "this kernel does not implement that call" from "your
/// argument was wrong" — and left a test unable to assert that the range check, rather
/// than the dispatch table, was what rejected a hostile pointer.
pub const EFAULT: u64 = u64::MAX - 13;

/// An argument was malformed: a length over the syscall's bound, or bytes that are not
/// valid UTF-8 where a string was required.
pub const EINVAL: u64 = u64::MAX - 21;

/// Service one call from the **native ThemeliOS ABI** — the numbers in
/// [`crate::arch::syscall::abi`], which `servers/libthemelios` encodes.
///
/// Returns `true` if `nr` belonged to the ABI and has been serviced (including by writing
/// an error), `false` if it did not, leaving the caller to try the EL0 test range.
///
/// # Register mapping
///
/// x86 scatters these across `rax`, `rdi`, `rsi`, `rdx`, `r10`, `r9` and `r8` in an order
/// driven by which registers `syscall` leaves alone. aarch64 has `x0`-`x5` free and in
/// sequence, so every call here is positional: arguments in order from `x0`, returns in
/// order from `x0`. The two architectures therefore agree on the *numbers* and on the
/// *order of the values*, and differ only in which register holds position N — which is the
/// entire premise of a portable `libthemelios`.
///
/// # Interrupt discipline
///
/// The SVC vector arrives with `DAIF.I` set, and `exceptions.rs` asserts it is still set at
/// `eret`. But `ipc_send`, `ipc_receive`, `ipc_call` and `ipc_reply` can all block, and a
/// task that blocks with interrupts masked never gets a timer tick to be scheduled off —
/// the node simply stops. So the blocking arms unmask around the call and re-mask after,
/// which is the same thing x86's `cpu::sti()` does at these sites, made symmetric because
/// here there is an assertion that will catch an unbalanced path.
///
/// `SYS_EXIT` is the exception: it does not return, so it re-masks *before* blocking rather
/// than after.
fn dispatch_native(frame: &mut SyscallFrame, nr: u64, a: [u64; 6]) -> bool {
    use crate::arch::syscall::abi;

    /// Run a possibly-blocking body with interrupts unmasked, restoring the mask after.
    ///
    /// Not a bare `enable()`/`disable()` pair at each site: the SVC exit assertion turns a
    /// forgotten `disable()` into a debug panic far from the arm that forgot it, and there
    /// are seven such arms.
    fn blocking<T>(body: impl FnOnce() -> T) -> T {
        super::irq::enable();
        let out = body();
        super::irq::disable();
        out
    }

    match nr {
        abi::SYS_NULL => frame.set_ret(0),

        // x0 = endpoint, x1-x4 = words, x5 = badge.
        abi::SYS_SEND => {
            let msg = crate::ipc::IpcMessage::new([a[1], a[2], a[3], a[4]]);
            let r = blocking(|| crate::ipc::ipc_send(a[0], msg, a[5]));
            frame.set_ret(match r {
                Ok(()) => 0,
                Err(_) => !0u64,
            });
        }

        // x0 = endpoint. Returns words[0..4], badge, reply_token in x0-x5.
        abi::SYS_RECEIVE => {
            match blocking(|| crate::ipc::ipc_receive(a[0])) {
                Ok(m) => frame.set_rets(&[
                    m.words[0], m.words[1], m.words[2], m.words[3], m.badge, m.reply_token,
                ]),
                Err(_) => frame.set_ret(!0u64),
            }
        }

        // x0 = endpoint, x1-x4 = words, x5 = badge. Returns the four reply words in x0-x3.
        abi::SYS_CALL => {
            let msg = crate::ipc::IpcMessage::new([a[1], a[2], a[3], a[4]]);
            match blocking(|| crate::ipc::ipc_call(a[0], msg, a[5])) {
                Ok(r) => frame.set_rets(&[r.words[0], r.words[1], r.words[2], r.words[3]]),
                Err(_) => frame.set_ret(!0u64),
            }
        }

        // x0 = endpoint, x1 = reply_token, x2-x5 = words.
        abi::SYS_REPLY => {
            let msg = crate::ipc::IpcMessage::new([a[2], a[3], a[4], a[5]]);
            let r = blocking(|| crate::ipc::ipc_reply(a[0], a[1], msg));
            frame.set_ret(match r {
                Ok(()) => 0,
                Err(_) => !0u64,
            });
        }

        // Non-blocking, so no unmask: x0 = 1 with words[0..4] in x1-x4 and the token in x5
        // when a message was waiting, else x0 = 0.
        //
        // Note the shift relative to `SYS_RECEIVE`, which is not a mistake and is inherited
        // from x86: there, `rax` carries the flag and word 0 moves down to `rdi`. Keeping
        // the same shape means one `libthemelios` body works on both.
        abi::SYS_TRY_RECEIVE => match crate::ipc::ipc_try_receive(a[0]) {
            Ok(Some(m)) => frame.set_rets(&[
                1,
                m.words[0],
                m.words[1],
                m.words[2],
                m.words[3],
                m.reply_token,
            ]),
            Ok(None) => frame.set_ret(0),
            Err(_) => frame.set_ret(!0u64),
        },

        abi::SYS_YIELD => {
            blocking(crate::sched::yield_now);
            frame.set_ret(0);
        }

        // 100 Hz tick x 10. A plain atomic read; nothing to unmask for.
        abi::SYS_UPTIME_MS => {
            frame.set_ret(crate::arch::time::tick_count().wrapping_mul(10))
        }

        // x0 = the byte to print.
        //
        // Not to be confused with `nr::DEBUG_PRINT` in the EL0 test range, which takes a
        // (pointer, length) pair and prints a whole string. The two are genuinely different
        // calls that happen to share a name, and before 8.5b they also shared the number 7 —
        // which is exactly why the test range moved.
        abi::SYS_DEBUG_PRINT => {
            crate::print!("{}", (a[0] & 0xFF) as u8 as char);
            frame.set_ret(0);
        }

        abi::SYS_EXIT => {
            crate::println!(
                "[syscall] SYS_EXIT: task {} exit code {}",
                crate::sched::current_task_id(),
                a[0]
            );
            // Route the code to the IPC round trip's slot if that test owns this task.
            // Same arrangement as the soak's, and for the same reason: a single global
            // exit slot shared between EL0 tests has the second exit overwrite the first.
            super::el0_ipc::note_exit(a[0]);
            // Blocks and never returns, so unlike the arms above there is no "after" in
            // which to restore the mask. It is already masked and stays that way.
            crate::sched::block_current_task();
        }

        // The filesystem syscalls, implemented in 8.6. Six numbers left the `ENOSYS` list
        // below to get here, which is exactly the mechanism that list's comment described:
        // *"deleting a number from this list is how it becomes implemented, and a list is
        // something you can read to see what is missing."*
        //
        // `crate::fs::syscall::dispatch` is the same function x86 calls — it moved out of
        // `arch::x86_64::syscall` in this sub-phase and reads its arguments through the
        // frame's positional accessors, so there is no aarch64 copy to drift.
        //
        // Interrupts are unmasked first and for the same reason as x86's `sti()` here:
        // every arm blocks on the ring-3 filesystem server through `vfs_*`, and a task
        // that blocks with `DAIF.I` set is never woken to be scheduled again. `blocking`
        // is the local helper that pairs the unmask with restoring the entry mask
        // afterwards.
        abi::SYS_OPEN
        | abi::SYS_READ_FILE
        | abi::SYS_WRITE_FILE
        | abi::SYS_CLOSE
        | abi::SYS_STAT
        | abi::SYS_READDIR => blocking(|| crate::fs::syscall::dispatch(frame)),

        // The socket syscalls, implemented in 8.7. Ten numbers left the `ENOSYS` list
        // below to get here — the same mechanism that list's comment describes and that
        // 8.6 used for the six filesystem numbers.
        //
        // `crate::net::syscall::dispatch` is the same function x86 calls. Interrupts are
        // unmasked first for the same reason as the filesystem arm: every one of these can
        // block on the ring-3 net server, and a task that blocks with `DAIF.I` set is
        // never woken to be scheduled again.
        abi::SYS_SOCKET
        | abi::SYS_BIND
        | abi::SYS_SENDTO
        | abi::SYS_RECVFROM
        | abi::SYS_SOCKET_CLOSE
        | abi::SYS_CONNECT
        | abi::SYS_LISTEN
        | abi::SYS_ACCEPT
        | abi::SYS_TCP_SEND
        | abi::SYS_TCP_RECV => blocking(|| crate::net::syscall::dispatch(frame)),

        // The management ABI, implemented here as of 8.10 — **and with it the explicit
        // `ENOSYS` list this arm was the last entry of is gone.** That list existed so
        // that "what is not implemented yet" was something a reader could grep, and
        // deleting a number from it was how a call became implemented; 8.6 took the six
        // filesystem numbers, 8.7 took ten socket numbers, and this is the last one.
        //
        // `crate::mgmt::syscall::dispatch` is the same function x86 calls — it moved out
        // of `arch::x86_64::syscall` in this sub-phase, where it named `frame.rdi`/`rsi`/
        // `rdx`/`r10`/`r8`/`r9`, and reads the frame's positional accessors instead.
        //
        // Unmasked for the same reason as the filesystem and socket arms: the `listen`
        // verb blocks on the ring-3 net server, and a task that blocks with `DAIF.I` set
        // is never woken to be scheduled again.
        abi::SYS_MGMT => blocking(|| crate::mgmt::syscall::dispatch(frame)),

        _ => return false,
    }
    true
}

/// Undo the per-CPU-base swap the syscall entry performed — **nothing to do on aarch64.**
///
/// The x86_64 counterpart issues `swapgs`, because that architecture reaches its `PerCpu`
/// block through a segment base that the syscall entry swaps and the exit stub swaps back;
/// a path that never reaches the exit stub has to undo it by hand.
///
/// aarch64 has no such pairing to undo, and the reason is structural rather than a
/// coincidence worth re-checking later. `TPIDR_EL1` holds the `PerCpu` pointer and is
/// rewritten on **every** context switch (Phase 7.3 chose that deliberately, as the
/// structural form of the Phase 4.5 stale-GS fix), so it is never left in a
/// "belongs to userspace" state that an exit path would need to restore. `TPIDR_EL0` is
/// userspace's own and is saved and restored per task.
///
/// So this is an empty function, not a stub standing in for unfinished work — which is why
/// it says so here rather than being left to look like an oversight when 8.9 un-gates
/// `mod linux` on this architecture.
///
/// # Safety
///
/// Same contract as the x86_64 counterpart, so callers need no `cfg`. Nothing is done, so
/// nothing can go wrong.
#[inline(always)]
#[allow(clippy::missing_safety_doc)]
pub unsafe fn unwind_entry_state() {}

/// Dispatch one syscall from an EL0 exception frame.
///
/// Reads the number and arguments, and writes the result back, **through the positional
/// accessors** rather than by indexing `frame.x` directly.
///
/// That is deliberate and is the only thing making the aarch64 half of
/// [`crate::arch::syscall`] load-bearing. The facade's whole job is the mapping
/// number→`x8`, args→`x0`-`x5`, return→`x0`; on this architecture nothing else calls it
/// yet, because its consumer (`mod linux`) is still x86-gated. So if dispatch indexed the
/// array itself, a wrong accessor — `nr()` reading `x[7]`, say — would compile, ship, and
/// be caught by no test on either architecture.
///
/// Routing the live syscall path through them was not by itself enough, and an earlier
/// version of this comment overclaimed that it was. A review mutation-tested all ten and
/// found six inert: `arg2`-`arg5`, `ret_mut` and `user_pc` were unreferenced here, and
/// `arg4`, `arg5` and `ret_mut` were unreferenced on **both** architectures — the arm64
/// build was printing `methods arg2, arg3, arg4, arg5, ret_mut, and user_pc are never
/// used` while the comment claimed otherwise. `SUM6` and `GETPC` exist to close that: with
/// them, every one of the ten is on the boot path and mutating any of them fails the EL0
/// self-test.
///
/// **Every input is read before the return is written.** On this architecture `set_ret`
/// and `ret_mut` write `x0`, which *is* `arg0` — so writing the return first would destroy
/// argument 0. That is the aarch64 mirror of x86's `rax` number/return alias, and reading
/// all inputs up front satisfies both; see [`crate::arch::syscall`].
///
/// **Does not touch `frame.elr`.** `ELR_EL1` already points past the `svc`; see the note
/// on the dispatch arm in `exceptions.rs`.
pub fn dispatch(frame: &mut SyscallFrame) {
    let nr = frame.nr();
    let a0 = frame.arg0();
    let a1 = frame.arg1();
    let a2 = frame.arg2();
    let a3 = frame.arg3();
    let a4 = frame.arg4();
    let a5 = frame.arg5();
    let pc = frame.user_pc();

    #[cfg(feature = "bench")]
    crate::bench::count_syscall(nr);

    // **Linux-personality processes route through the Linux table, before anything else
    // looks at the number** (Phase 8.9). The x86 dispatcher has had this since 5.1; this
    // is its aarch64 counterpart, and it is the switch that makes `mod linux` reachable
    // here at all rather than merely compiled. Until 8.9 the module built for aarch64 and
    // nothing called into it, which showed up as `sys_clone`, `thread_exit`, `exit_group`
    // and `thread_trampoline` all reported dead on this architecture and live on the other.
    //
    // It must come first, and the reason is not performance: **the two ABIs' numbers
    // collide.** Linux `write` is 64 on this architecture and the native `SYS_MGMT` is in
    // the same low range; the *process's personality*, never the number, chooses the table.
    // Ordering this after `dispatch_native` would silently service some Linux calls as
    // native ones.
    //
    // Safe for the bare-EL0 self-tests, which deliberately drop to EL0 with no process at
    // all: `process::personality` answers `Native` for a pid with no table entry, so
    // `user_selftest`, `el0_ipc` and the soak keep reaching `dispatch_native` below.
    if crate::process::personality(crate::sched::current_process_id())
        == crate::process::Personality::Linux
    {
        crate::linux::syscall::dispatch(frame);
        return;
    }

    // The native ABI first. Its range and the EL0 test range are disjoint by assertion (see
    // `nr::ABI_MAX`), so this ordering is a statement about which path matters, not a
    // precedence rule — no number can match in both.
    if dispatch_native(frame, nr, [a0, a1, a2, a3, a4, a5]) {
        return;
    }

    // `SUM6` writes its result through `ret_mut` instead of returning it, so that accessor
    // is on the live path too. It returns early for that reason.
    if nr == nr::SUM6 {
        let sum = a0
            .wrapping_add(a1)
            .wrapping_add(a2)
            .wrapping_add(a3)
            .wrapping_add(a4)
            .wrapping_add(a5);
        *frame.ret_mut() = sum;
        return;
    }

    // Soak accounting, before the call is serviced so a task that never returns from a
    // syscall is still counted as having made it. No-ops unless the soak is running.
    super::el0_soak::note_syscall();

    let ret = match nr {
        nr::DEBUG_PRINT => sys_debug_print(a0, a1),
        nr::ADD => a0.wrapping_add(a1),
        nr::GETPC => {
            LAST_USER_PC.store(pc, Ordering::Relaxed);
            pc
        }
        nr::FPCHECK => {
            super::el0_soak::note_fp(a0, a1, a2);
            0
        }
        nr::GETTLS => {
            let tls: u64;
            // SAFETY: reading a thread-pointer register has no side effects.
            unsafe { core::arch::asm!("mrs {}, TPIDR_EL0", out(reg) tls, options(nomem, nostack)) };
            super::el0_soak::note_tls(tls);
            tls
        }
        nr::EXIT => {
            // Code first, flag second, with the flag released — so an observer that sees
            // `EXITED` is guaranteed to see the code that goes with it. See `exit_status`.
            // A soak task's exit belongs to its own per-task slot, not the single
            // global pair the 8.4b self-test uses — two tasks exiting into one slot
            // would have the second silently overwrite the first.
            if !super::el0_soak::note_exit(a0) {
                EXIT_CODE.store(a0, Ordering::Relaxed);
                EXITED.store(true, Ordering::Release);
            }

            // **Park the task rather than returning to it.** There is still no EL0 task
            // teardown — the stack, address space, ASID and task slot are not reclaimed —
            // but blocking is enough to stop it *consuming the CPU*, and that turns out to
            // matter far more than the leak.
            //
            // Until 8.4d every EL0 payload returned from `SYS_EXIT` into a `b .` spin, on
            // the reasoning that a self-test task which never runs again is harmless. With
            // one such task that was nearly true. With three — 8.4b's plus the soak's two —
            // a review measured the arm64 suite going from 54 s to 83 s, of which only ~2 s
            // was the soak's 131k syscalls: the rest was TCG faithfully emulating three
            // infinite loops that had taken over three quarters of every round-robin cycle,
            // for the whole suite and the interactive shell, in the shipped ISO.
            //
            // Blocking from inside the syscall handler is sound for exactly the reason the
            // IRQ arm may call `schedule()`: the exception frame lives on this task's own
            // kernel stack, so switching away leaves it intact. Nothing ever wakes this
            // task, so `block_current_task` does not return and the `eret` below is never
            // reached — which is the intended meaning of `exit`.
            crate::sched::block_current_task();
            0
        }
        _ => ENOSYS,
    };

    frame.set_ret(ret);
}

/// `SYS_DEBUG_PRINT` — copy a string out of userspace and print it.
///
/// Bounds-checks the range against the user regime before reading a byte of it. The check
/// is the point of the syscall existing this early: it is the first code in the port that
/// takes a pointer *from* userspace, and getting it wrong is how a kernel reads or writes
/// its own memory at a user process's request.
fn sys_debug_print(ptr: u64, len: u64) -> u64 {
    /// Longest string this will print. Bounds the work a single syscall can cause, and
    /// keeps the stack buffer below fixed.
    const MAX: usize = 256;

    if len as usize > MAX {
        return EINVAL;
    }
    let mut buf = [0u8; MAX];
    // SAFETY: `copy_from_user_bounds_only` is unsafe because a range inside the EL0 regime
    // is not a *mapped* range — see its docs. The obligation discharged here is the
    // caller-context one: this runs on the syscall path, so the address space the pointer
    // belongs to is the one currently installed in `TTBR0_EL1`. The fault risk is the
    // documented open hole, not something this call site can close.
    //
    // **The bounds-only pair is correct here and the strong one would be wrong.** This is
    // an EL0 *test* syscall, reached by payloads that run with no process-table entry (see
    // that module's docs); `arch::uaccess::user_range_ok` resolves through the process
    // table and would reject every pointer they pass, turning the self-tests red for a
    // reason unrelated to what they test.
    let copied =
        unsafe { super::uaccess::copy_from_user_bounds_only(&mut buf[..len as usize], ptr) };
    match copied {
        Ok(()) => {
            // Only valid UTF-8 is printed; anything else is reported rather than passed
            // through, so a malformed pointer cannot spray bytes at the console.
            match core::str::from_utf8(&buf[..len as usize]) {
                Ok(s) => {
                    crate::print!("{s}");
                    // Record that a copy from userspace actually completed and produced
                    // printable bytes. Without this the self-test cannot tell a working
                    // uaccess path from a completely broken one: the EL0 payload ignores
                    // this syscall's return value, so breaking `copy_from_user` outright
                    // removes only a console line that nothing asserts on. A review
                    // measured exactly that — mutating this function to fail
                    // unconditionally still produced `el0: PASS`.
                    PRINTED_BYTES.fetch_add(len, Ordering::Relaxed);
                    len
                }
                Err(_) => EINVAL,
            }
        }
        Err(_) => EFAULT,
    }
}

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Set when an EL0 payload calls `SYS_EXIT`, with the code it passed.
static EXITED: AtomicBool = AtomicBool::new(false);
static EXIT_CODE: AtomicU64 = AtomicU64::new(0);

/// The `user_pc()` value observed by the most recent `SYS_GETPC`.
///
/// Checked by the EL0 self-test against the payload's code page. Without it `user_pc` is
/// referenced by nothing on this architecture and a mutation to it ships green — measured.
static LAST_USER_PC: AtomicU64 = AtomicU64::new(0);

/// The `user_pc` the last `SYS_GETPC` observed, or 0 if none has run.
pub fn last_user_pc() -> u64 {
    LAST_USER_PC.load(Ordering::Relaxed)
}

/// Total bytes successfully copied out of userspace and printed by `SYS_DEBUG_PRINT`.
///
/// The self-test's only evidence that [`super::uaccess`] works. See the note at the
/// increment site for why an indirect observation is needed at all.
static PRINTED_BYTES: AtomicU64 = AtomicU64::new(0);

/// Bytes `SYS_DEBUG_PRINT` has copied from userspace and printed since the last clear.
pub fn printed_bytes() -> u64 {
    PRINTED_BYTES.load(Ordering::Acquire)
}

/// Whether an EL0 payload has called `SYS_EXIT`, and with what code.
///
/// `Acquire`/`Release` against the store pair rather than `Relaxed` on both sides. On the
/// current UP kernel `Relaxed` is sufficient — a single PE is self-consistent — but this is
/// a `pub` API whose whole purpose is one context observing another's progress, and it
/// would be read as correct long after SMP makes it wrong. The ordering costs nothing on
/// aarch64 here and makes the flag actually mean "the code is visible too".
pub fn exit_status() -> Option<u64> {
    if EXITED.load(Ordering::Acquire) {
        Some(EXIT_CODE.load(Ordering::Relaxed))
    } else {
        None
    }
}

/// Clear the recorded exit status and the print accounting, so a second EL0 run starts
/// from a known state.
pub fn clear_exit_status() {
    EXIT_CODE.store(0, Ordering::Relaxed);
    PRINTED_BYTES.store(0, Ordering::Relaxed);
    EXITED.store(false, Ordering::Release);
}

// --- Dropping to EL0 ---

/// `SPSR_EL1` for a fresh entry to EL0.
///
/// `M[3:0] = 0b0000` is **EL0t** — EL0 using `SP_EL0`, the only mode a user thread runs
/// in. `DAIF` is left clear so userspace runs with interrupts enabled and remains
/// preemptible; a task that could mask interrupts by being entered with them masked would
/// be able to monopolise the CPU without executing a single privileged instruction.
///
/// Built from a constant rather than by editing a saved `SPSR`, because the field this
/// controls is the one that decides *which exception level `eret` returns to*.
const SPSR_EL0T: u64 = 0;

/// `SPSR_EL1.M[3:0]` mask, and the EL0t value it must hold for a return to userspace.
const SPSR_M_MASK: u64 = 0b1111;
const SPSR_M_EL0T: u64 = 0b0000;

/// A build error if [`SPSR_EL0T`] is ever edited to something that is not EL0t.
///
/// `M = 0b0100` would `eret` to **EL1** at whatever `ELR_EL1` holds — a privilege
/// escalation costing one field — and `M = 0b0001` is Reserved, which sets `PSTATE.IL` and
/// halts the node on the next instruction fetch. Both were reproduced deliberately by
/// 8.spike. This catches the edit; see `enter_el0`'s docs for why it is not, and cannot be,
/// a runtime guard while the value is a constant.
const _: () = assert!(
    SPSR_EL0T & SPSR_M_MASK == SPSR_M_EL0T,
    "SPSR_EL0T is not EL0t — enter_el0's eret would not reach userspace"
);

/// Enter EL0 at `entry` with stack `sp`, and do not come back.
///
/// ## Why this validates `SPSR_EL1` immediately before `eret`
///
/// On x86, `sysretq` returns to ring 3 *by construction* — the instruction encodes the
/// privilege change. On aarch64 the target exception level is a **data field in a
/// clobberable system register**, and `eret` obeys it. That makes this the more dangerous
/// of the two, not the less, in two distinct ways:
///
/// **Privilege escalation.** `M = 0b0000` is EL0t; `M = 0b0100` is EL1t.
/// `IllegalExceptionReturn` rejects only returns to a *higher* EL, so EL1→EL1 is
/// perfectly legal. One flipped bit and `eret` returns to **EL1** at whatever `ELR_EL1`
/// holds. 8.spike confirmed this by doing it deliberately: redirecting an `eret` from EL0
/// to EL1 took exactly one field.
///
/// **A user-reachable node halt.** `M = 0b0001` is Reserved. `SetPSTATEFromPSR` then takes
/// the `illegal_psr_state` branch: it sets `PSTATE.IL` and *skips* the assignment of
/// `PSTATE.EL`/`PSTATE.SP`, so the PE stays at EL1 on `SP_EL1` and the next instruction
/// fetch raises Illegal Execution State — EL1 to EL1, vector slot 4, which this kernel
/// treats as fatal. 8.spike reproduced it: `ESR 0x3a000000` (EC 0x0E), `SPSR 0x1003c5`.
///
/// So the value is checked against `SPSR_M_EL0T` — but **at compile time, not before the
/// `eret`**, and it is worth being exact about what that does and does not buy.
///
/// The check is `const`: `SPSR_EL0T` is a constant, so the comparison is constant-folded
/// and costs nothing at runtime. It catches the failure mode that can actually happen here
/// — someone editing `SPSR_EL0T` to a value that is not EL0t — at the point of the edit.
///
/// It is **not** the aarch64 counterpart of the canonical-`RCX` check on the x86 syscall
/// exit path, and an earlier version of this comment claimed it was. That check tests a
/// runtime value an attacker controls. This one tests a literal against a literal. There
/// is no attacker-controlled input to `enter_el0` at all today: both `entry` and `sp` come
/// from the kernel, and the SPSR is a constant. A runtime read-back of `SPSR_EL1` between
/// the `msr` and the `eret` would be the honest analog, and is the right thing to add when
/// this function starts taking a caller-supplied PSTATE — at which point the value stops
/// being a constant and the compile-time check stops applying.
///
/// ## SError
///
/// `DAIFSet, #0xf` masks SError as well as IRQ/FIQ/Debug across the register writes.
/// Phase 7.2 unmasks SError at boot and 7.3 made every task inherit it unmasked, which is
/// safe today only because an SError at EL1 is fatal — so a clobbered `ELR`/`SPSR` never
/// gets a chance to matter. This sub-phase makes the lower-EL synchronous path
/// *resumable*, so that reasoning expires: an SError landing between these writes and the
/// `eret` would corrupt all of them and then return somewhere arbitrary. Masking the full
/// set across the tail is the cheap half of the fix; the other half — deciding whether
/// SError-at-EL1 stays fatal once EL0 exists — belongs with the fault-handling work.
///
/// # Safety
///
/// Transfers control to `entry` at EL0 with `sp` as its stack. Both must be mapped in the
/// currently installed `TTBR0_EL1` tree with appropriate permissions, and this never
/// returns to the caller.
pub unsafe fn enter_el0(entry: u64, sp: u64) -> ! {
    // SAFETY: masks all of DAIF, installs the EL0 context, and `eret`s. Nothing after the
    // mask can preempt, so ELR/SPSR/SP_EL0 cannot be rewritten by another task between
    // being set and being consumed.
    unsafe {
        core::arch::asm!(
            "msr DAIFSet, #0xf",
            "msr ELR_EL1, {entry}",
            "msr SP_EL0, {sp}",
            "msr SPSR_EL1, {spsr}",
            "eret",
            entry = in(reg) entry,
            sp = in(reg) sp,
            spsr = in(reg) SPSR_EL0T,
            options(noreturn, nostack),
        )
    }
}

/// Drop to EL0 with three argument words already in `x0`-`x2`.
///
/// [`enter_el0`] leaves the general-purpose registers holding whatever the kernel entry
/// function left there, which is fine for a payload whose inputs are all assembled into it.
/// The 8.5b IPC payload's are not: its endpoint ids come from `create_endpoint` at runtime,
/// so they cannot be `const` operands, and baking them in would mean rewriting the page's
/// instructions — which is how a position-independent payload stops being one.
///
/// A fourth was added when a review found the payload covering only four of the fifteen
/// dispatcher arms; the extra endpoint is what lets it poll `TRY_RECEIVE`.
///
/// Passing them in registers is also a small check on the exception return in its own
/// right: if `eret` does not deliver `x0`-`x2` as set up here, every syscall in that payload
/// addresses the wrong endpoint and the test hangs rather than quietly passing.
///
/// # Safety
///
/// Same contract as [`enter_el0`]: `entry` and `sp` must be mapped in the currently
/// installed `TTBR0_EL1` tree with appropriate permissions, and this never returns.
pub unsafe fn enter_el0_with_args(entry: u64, sp: u64, args: [u64; 4]) -> ! {
    // SAFETY: as `enter_el0`, plus the three argument registers. `x0`-`x2` are set last,
    // after every other `msr`, so nothing between here and `eret` can clobber them — the
    // register operands below are constrained to `reg`, which excludes the explicitly named
    // `in("x0")` and friends.
    unsafe {
        core::arch::asm!(
            "msr DAIFSet, #0xf",
            "msr ELR_EL1, {entry}",
            "msr SP_EL0, {sp}",
            "msr SPSR_EL1, {spsr}",
            "eret",
            entry = in(reg) entry,
            sp = in(reg) sp,
            spsr = in(reg) SPSR_EL0T,
            in("x0") args[0],
            in("x1") args[1],
            in("x2") args[2],
            in("x3") args[3],
            options(noreturn, nostack),
        )
    }
}

// --- The EL0 payload ---
//
// Written as assembly the toolchain assembles, and copied byte-for-byte into a user page
// at test time. Two alternatives were rejected:
//
//   * Hard-coded instruction words. No assembler checks them, and a wrong encoding
//     produces an undefined-instruction abort from EL0 that reads like a broken vector
//     table rather than a typo in a constant.
//   * Mapping the kernel's own .text into the user tree. Kernel text lives in the high
//     half (TTBR1); EL0 cannot reach it at all, and making it reachable would be a far
//     larger hole than the test is worth.
//
// The payload must be position-independent, since it executes at a user VA unrelated to
// where it was linked. It uses only immediate `mov`, `svc`, SP-relative `str`/`ldr`, a
// PC-relative `adr`, and a self-relative `b` — every one of which is either absolute-free
// or relative to a register the kernel supplies, so it is.
//
// It also requires `sp` to arrive 16-byte aligned: `str x0, [sp, #-16]!` at EL0 raises an
// SP-alignment fault otherwise (SCTLR_EL1.SA0), which would present as a mysterious data
// abort from userspace. `EL0_STACK_VA` plus a page satisfies this.

core::arch::global_asm!(
    r#"
.section .rodata
.balign 4
.globl el0_payload_start
.globl el0_payload_end
.globl el0_payload_msg
.globl el0_payload_msg_end
el0_payload_start:
    // ADD(40, 2) -> x0 should come back 42.
    mov  x8, #{nr_add}
    mov  x0, #40
    mov  x1, #2
    svc  #0

    // Park the result on the **user stack** rather than in a register, and read it back
    // after the next two syscalls. This is the only thing in the port that makes SP_EL0
    // load-bearing, and it is here on purpose: with the result stashed in x19 instead, a
    // review zeroed SP_EL0 on every single exception return and the self-test still
    // passed, because no EL0 code ever touched its stack. Now that mutation faults on the
    // reload — the payload is the test's only instrument for the frame's SP_EL0 slot, so
    // it has to actually use the register the slot exists to preserve.
    str  x0, [sp, #-16]!

    // DEBUG_PRINT(msg, len) — the message sits immediately after the code, and is
    // reached PC-relative so the payload works at whatever user VA it is copied to.
    mov  x8, #{nr_print}
    adr  x0, el0_payload_msg
    mov  x1, #(el0_payload_msg_end - el0_payload_msg)
    svc  #0

    // SUM6(1, 2, 4, 8, 16, 32) -> 63. Exercises arg2-arg5 and ret_mut, none of which any
    // other syscall touches — a review proved all four could be wrong and still ship
    // green. Powers of two so a single wrong accessor shifts the sum by a distinct
    // amount instead of possibly cancelling against another.
    mov  x8, #{nr_sum6}
    mov  x0, #1
    mov  x1, #2
    mov  x2, #4
    mov  x3, #8
    mov  x4, #16
    mov  x5, #32
    svc  #0
    str  x0, [sp, #-16]!    // park the sum; second stack use, second SP_EL0 dependency

    // GETPC -> the address this payload resumes at. The kernel records it and the
    // self-test asserts it lies inside this code page, which is what makes `user_pc` a
    // checked mapping rather than a plausible-looking one.
    mov  x8, #{nr_getpc}
    svc  #0

    // EXIT(ADD result + SUM6 result) = 42 + 63 = 105. One number carrying both, so a
    // wrong accessor anywhere in either call changes the exit code the test asserts on.
    // Recovering both operands from the stack keeps SP_EL0 load-bearing across four
    // syscalls rather than one.
    ldr  x1, [sp], #16      // the SUM6 result
    ldr  x0, [sp], #16      // the ADD result
    add  x0, x0, x1
    mov  x8, #{nr_exit}
    svc  #0

    // SYS_EXIT does not yet unwind the task, so spin rather than falling into whatever
    // follows. The self-test observes the exit status, not this loop.
1:  b    1b

el0_payload_msg:
    .ascii "[el0] hello from userspace\n"
el0_payload_msg_end:
el0_payload_end:
"#,
    // Substituted, never written as literals.
    //
    // These were `mov x8, #1` .. `#5` until 8.5b moved the EL0 test calls out of the ABI's
    // range. Five literals in a string the compiler does not check against `nr`, updated by
    // hand — that is precisely the shape of edit that leaves one behind, and a missed one
    // does not fail to build: it issues a *different, valid* syscall. As `const` operands
    // the assembler takes the numbers from `nr` itself, so the payload cannot drift from
    // the dispatcher again.
    nr_add = const nr::ADD,
    nr_print = const nr::DEBUG_PRINT,
    nr_sum6 = const nr::SUM6,
    nr_getpc = const nr::GETPC,
    nr_exit = const nr::EXIT,
);

unsafe extern "C" {
    static el0_payload_start: u8;
    static el0_payload_end: u8;
    static el0_payload_msg: u8;
    static el0_payload_msg_end: u8;
}

/// Length of the message the payload passes to `SYS_DEBUG_PRINT`.
///
/// Taken from the assembler's own symbols rather than written as a literal beside the
/// self-test that checks it. The test asserts that exactly this many bytes made it through
/// `copy_from_user`, so a literal here would turn any edit to the message into a spurious
/// failure — or, worse, would be "fixed" by adjusting the constant until it matched,
/// which is how an assertion quietly stops asserting.
pub fn msg_len() -> u64 {
    // No `unsafe` needed: `&raw const` only takes the addresses, and never reads through
    // them. Both symbols are defined by the `global_asm!` block above and bracket the
    // message bytes.
    (&raw const el0_payload_msg_end) as u64 - (&raw const el0_payload_msg) as u64
}

/// The assembled EL0 payload, as bytes to copy into a user page.
pub fn payload() -> &'static [u8] {
    // SAFETY: both symbols are defined by the `global_asm!` block above and bracket a
    // contiguous run of bytes in `.rodata`.
    unsafe {
        let start = &raw const el0_payload_start;
        let end = &raw const el0_payload_end;
        core::slice::from_raw_parts(start, end as usize - start as usize)
    }
}

/// The aarch64 counterpart of x86's `test_syscall_round_trip`, for the suite's
/// `test_syscall` entry (Phase 8.10).
///
/// # What this is, and what it deliberately is not
///
/// `test_syscall` was one of the entries Phase 8 marked "retired by reframing rather than
/// porting", with the stated reason that "half the body verifies x86 MSRs with no aarch64
/// analogue; the ring-3 half's counterpart is the boot-time el0 self-test, not a suite
/// entry". Both halves of that are true, and neither makes the *test* x86-specific: the
/// property it asserts is **the syscall entry mechanism is correctly configured and its
/// dispatcher behaves**, which holds on any architecture that has syscalls. Only the
/// registers differ.
///
/// So this asserts the same two things the x86 body's parts 1 and 2 assert, in this
/// architecture's spelling:
///
/// * **Configuration.** `VBAR_EL1` holds the address of the vector table `exceptions::init`
///   installed. This is `LSTAR` pointing at `syscall_entry` — "a trap goes where we said
///   it goes" — and, like it, 2 KiB alignment is part of the contract, since `VBAR_EL1`
///   ignores the low 11 bits and would otherwise silently use a different address.
/// * **Dispatch.** A synthetic frame carrying `SYS_NULL` comes back 0, and one carrying a
///   number in no table comes back [`ENOSYS`]. Called directly, as the x86 body calls
///   `syscall_dispatch`, so the dispatcher's behaviour is checked without needing a task.
///
/// **It does not re-do the x86 body's part 3**, a real ring-3 round trip through mapped
/// user pages and hand-written shellcode. That exists here and is stronger than the x86
/// version — `el0_ipc` drops to EL0 and folds ten syscall returns into a rolling hash, and
/// the EL0 soak runs two address spaces across 65536 syscalls — but both are boot
/// self-tests, asserted by the CI arm64 smokes rather than by a suite entry. Re-entering
/// EL0 from inside a suite test would duplicate that machinery wholesale to assert
/// something already asserted twice on every boot. Stated plainly because this body is
/// therefore *narrower* than its amd64 counterpart, and a reader comparing the two should
/// know which part moved and where it went rather than infer equivalence from a green line.
pub fn test_syscall_round_trip() -> Result<(), &'static str> {
    use crate::arch::syscall::abi;

    // --- Part 1: the trap goes where we installed it ---

    let vbar: u64;
    // SAFETY: reading a system register with no side effects at EL1.
    unsafe {
        core::arch::asm!("mrs {}, VBAR_EL1", out(reg) vbar, options(nomem, nostack));
    }
    if vbar != super::exceptions::vector_table_addr() {
        return Err("VBAR_EL1 does not hold the installed vector table address");
    }
    if vbar & 0x7ff != 0 {
        return Err("VBAR_EL1 is not 2 KiB aligned — exceptions land at a different address");
    }

    // --- Part 2: the dispatcher, driven directly ---
    //
    // `ExceptionFrame` is all-public and `dispatch` reads the frame rather than the live
    // registers, so a synthetic one is enough. `elr`/`spsr` are untouched by this path
    // (`dispatch`'s docs say so), and the EL0-test range needs no process.
    let mut frame = super::exceptions::ExceptionFrame {
        x: [0; 31],
        elr: 0,
        spsr: 0,
        esr: 0,
        far: 0,
        sp_el0: 0,
        tpidr_el0: 0,
    };

    frame.x[8] = abi::SYS_NULL;
    dispatch(&mut frame);
    if frame.x[0] != 0 {
        return Err("SYS_NULL dispatch did not return 0");
    }

    // A number in neither the native ABI nor the EL0 test range. Taken well above both so
    // it cannot become implemented by a later sub-phase adding a number — which is what
    // happened to `ENOSYS_PROBE_NR`, twice, before 8.10 retired it.
    frame.x[8] = u64::MAX / 2;
    frame.x[0] = 0;
    dispatch(&mut frame);
    if frame.x[0] != ENOSYS {
        return Err("an unimplemented syscall number did not return ENOSYS");
    }

    Ok(())
}
