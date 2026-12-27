//! # Linux compatibility layer (Phase 5)
//!
//! ThemeliOS is not Linux, but it aims to run unmodified OCI/Docker container
//! images — which are Linux ELF binaries speaking the Linux syscall ABI. This
//! module is the compatibility layer that makes that possible.
//!
//! ## Phase 5.0 (this sub-phase)
//!
//! - [`elf`] — an ELF64 loader that maps a statically-linked `ET_EXEC` image into
//!   a process address space (W^X segments) and builds the SysV/Linux initial
//!   stack.
//! - [`exec_elf`] — the driver: create a process, load an ELF into it, build its
//!   stack, and enter it in ring 3.
//!
//! The Linux *syscall personality* (a per-process flag routing the `syscall`
//! entry through a Linux dispatch table) arrives in 5.1. 5.0 runs a program that
//! speaks the **native** ThemeliOS ABI, so loader correctness is validated
//! independently of Linux-ABI correctness.

/// The Linux syscall number table for the active architecture (Phase 8.8).
///
/// Extracted from `syscall.rs`'s named constants and `fs.rs`'s bare match literals so
/// that 8.9 can add aarch64's very different table beside it. See its module docs.
pub mod nr;

pub mod elf;
pub mod fs;
pub mod syscall;
pub mod thread;

use crate::process::{self, Personality, ProcessId};
use elf::{ByteSource, ElfError};

/// Load an ELF image from `src` into a fresh process, build its initial stack
/// with `args`/`envs`, and spawn it in ring 3. Returns the new process id.
///
/// For 5.0 the program uses the native ThemeliOS syscall ABI (so it can exit via
/// `SYS_EXIT`); 5.1 marks such processes with a Linux personality and routes
/// their syscalls through the Linux table.
pub fn exec_elf(
    name: &str,
    src: &dyn ByteSource,
    args: &[&str],
    envs: &[&str],
) -> Result<ProcessId, ElfError> {
    let (pid, _) = process::create_process(name, None);
    let loaded = elf::load_into(pid, src)
        .and_then(|img| Ok((elf::build_initial_stack(pid, &img, args, envs)?, img)));
    let (rsp, img) = match loaded {
        Ok(loaded) => loaded,
        Err(e) => {
            // The caller gets no pid back, so nothing else could free what was mapped.
            process::destroy_process(pid);
            return Err(e);
        }
    };
    // Record the per-process entry so the generic trampoline can `iretq` to it —
    // an ELF's entry and initial %rsp vary per image, unlike the servers' fixed
    // load address.
    process::set_user_entry(pid, img.entry, rsp);
    // `exec_elf` runs Linux binaries: route their syscalls through the Linux table.
    process::set_personality(pid, Personality::Linux);
    spawn_loaded(name, pid);
    Ok(pid)
}

/// Spawn a ring-3 task for a process whose ELF image and entry have already been
/// loaded/recorded (via [`elf::load_into`], [`elf::build_initial_stack`], and
/// [`process::set_user_entry`]). Split out from [`exec_elf`] so a caller can do
/// extra setup on the process — e.g. mapping a result region in the 5.0 test —
/// between loading and launch.
pub fn spawn_loaded(name: &str, pid: ProcessId) {
    crate::sched::spawn_in_process(name, elf_trampoline, pid);
}

/// Trampoline that drops a freshly-spawned task into ring 3 at its process's
/// loaded ELF entry point. Runs in kernel mode within the process's address
/// space (the scheduler installs it — CR3 on x86 from the task's `process_id`,
/// `TTBR0_EL1` on aarch64 from the root `spawn_in_process` copied into the task)
/// and never returns.
///
/// Distinct from the servers' `server_trampoline`, which hardcodes the fixed
/// load address — an ELF's entry/stack are per-image, read from the process.
///
/// ## Why this is arch-split, and how 8.9 found out
///
/// The ring 0→3 transition is the one thing in this module that cannot be written once:
/// `iretq` pops a five-word frame the caller pushes, `eret` reads `ELR_EL1`/`SPSR_EL1`.
/// 8.4d built the aarch64 side as `enter_el0`, and `linux::thread::thread_trampoline` has
/// used it since 8.9 un-gated this module.
///
/// What is worth recording is that **the arm64 kernel built for a whole sub-phase with the
/// x86 version of this function in it**, because 8.8 un-gated `mod linux` while the four
/// tests that reach `spawn_loaded` stayed skipped: a private function nothing calls is
/// never codegen'd, so its `asm!` is never handed to the assembler. The build was green and
/// the `iretq` was unassembled. The signal was in the warning list the whole time —
/// `warning: function 'elf_trampoline' is never used` on aarch64 and not on x86 — which is
/// the general rule worth keeping: on this port, a function dead on one architecture and
/// live on the other is a port that has not been attempted, not one that succeeded.
fn elf_trampoline() {
    let pid = crate::sched::current_process_id();
    let (user_rip, user_rsp) =
        process::user_entry(pid).expect("elf_trampoline: process has no recorded ELF entry");

    // The ELF's entry takes its arguments off the initial stack `build_initial_stack`
    // laid out (`argc` at `[sp]`), not in registers, so all four are zero here. A Linux
    // binary's `_start` reads `x0` as nothing in particular.
    #[cfg(target_arch = "aarch64")]
    // SAFETY: the ELF's code and stack pages were mapped USER in this process's address
    // space by the loader, and that address space is installed because `schedule()`
    // resolved it from this task's `ttbr0_root` before the trampoline ran. Never returns.
    unsafe {
        crate::arch::aarch64::syscall::enter_el0_with_args(user_rip, user_rsp, [0, 0, 0, 0]);
    }

    // SAFETY: the ELF's code/stack pages were mapped USER in this process's
    // address space by the loader; the selectors match the ring-3 GDT entries
    // (DPL=3). `iretq` performs the ring 0→3 transition atomically.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "push {ss}",
            "push {rsp}",
            "push {rflags}",
            "push {cs}",
            "push {rip}",
            "iretq",
            ss = in(reg) 0x1Bu64,      // USER_DATA_SELECTOR | RPL=3
            rsp = in(reg) user_rsp,
            rflags = in(reg) 0x202u64, // IF=1 + reserved bit 1
            cs = in(reg) 0x23u64,      // USER_CODE_SELECTOR | RPL=3
            rip = in(reg) user_rip,
            options(noreturn),
        );
    }
}
