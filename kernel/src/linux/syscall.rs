//! # Linux syscall dispatch (Phase 5.1)
//!
//! Services the Linux x86-64 syscall ABI for `Personality::Linux` processes. The
//! kernel's shared `syscall` entry (`arch::x86_64::syscall`) branches here when
//! the calling process is a Linux one — Linux syscall numbers collide with the
//! native ThemeliOS ones, so the *personality* selects the table.
//!
//! ## ABI
//!
//! - `rax` = syscall number; args in `rdi, rsi, rdx, r10, r8, r9`; return in `rax`.
//! - Errors are returned as `-errno` (two's complement) in `rax`, the Linux
//!   convention — the C runtime reads `rax` as a signed value and, if in
//!   `[-4095, -1]`, treats `-rax` as `errno`.
//!
//! ## Scope for 5.1
//!
//! The minimum a statically-linked program's `_start` needs to run and exit:
//! `write`/`writev` (stdout/stderr → serial), `read` (stdin → EOF), `brk`,
//! anonymous `mmap`/`munmap`/`mprotect`, `arch_prctl(SET_FS)` (TLS), `ioctl`
//! (isatty → `-ENOTTY`), `set_tid_address`, `clock_gettime`, `getrandom`, the
//! id-getters, and `exit`/`exit_group`. Filesystem syscalls over the VFS are 5.2;
//! threads + `futex` are 5.3. Everything unimplemented returns `-ENOSYS`.

use crate::arch::syscall::{copy_from_user, copy_to_user, user_range_ok, SyscallFrame};
// The Linux syscall numbers moved to `super::nr` in 8.8, where they are labelled as
// x86_64's and sit beside the aarch64 table 8.9 adds. They were 27 named constants here
// and twelve bare literals in `fs.rs`; see `nr`'s module docs for why the literals were
// the hazardous half.
use super::nr::*;
use crate::mm::addr::VirtAddr;
use crate::mm::page_table::PageFlags;
use crate::process::{self, LINUX_BRK_BASE};

extern crate alloc;

// --- Linux x86-64 syscall numbers (the subset we handle) ---
/// `socket(2)` — deliberately denied for containers (see the dispatch arm).
/// `wait4(2)` — no parent/child linkage exists, so it reports "no children".
/// `kill(2)` — a process may only signal itself (no cross-process signal cap).

// --- errno values (negated on return) ---
const EPERM: i64 = 1;
const ESRCH: i64 = 3;
const EBADF: i64 = 9;
const ECHILD: i64 = 10;
const ENOMEM: i64 = 12;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const ENOTTY: i64 = 25;
const ENOSYS: i64 = 38;

/// The most buffers one `writev` may name, as on Linux.
const IOV_MAX: u64 = 1024;

/// Encode `-errno` as the `u64` the caller reads back in `rax`.
fn err(e: i64) -> u64 {
    (-e) as u64
}

/// `arch_prctl` subfunction: set the `%fs` base (thread pointer / TLS).
///
/// x86_64 only, with `sys_arch_prctl` and its dispatcher arm: these are subfunction codes
/// of a syscall that does not exist on aarch64, where the thread pointer lives in
/// `TPIDR_EL0`. `cfg`'d rather than left to `allow(dead_code)` so that "this is absent on
/// the other architecture" and "nobody happens to call this" stay distinguishable.
#[cfg(target_arch = "x86_64")]
const ARCH_SET_FS: u64 = 0x1002;
/// `arch_prctl` subfunction: read the `%fs` base into a user pointer. x86_64 only; see
/// [`ARCH_SET_FS`].
#[cfg(target_arch = "x86_64")]
const ARCH_GET_FS: u64 = 0x1003;

/// `mmap` flag: anonymous mapping (not file-backed).
const MAP_ANONYMOUS: u64 = 0x20;

/// Dispatch one Linux syscall. Reads the number/args from `frame` and writes the
/// result (or `-errno`) into the frame's return slot via `set_ret`.
pub fn dispatch(frame: &mut SyscallFrame) {
    /// Run a possibly-blocking body with interrupts unmasked, restoring the mask after.
    ///
    /// A task that blocks with interrupts masked never gets a timer tick to be scheduled
    /// off, so the node simply stops — which is why these arms unmask at all. What 8.9
    /// added is the **re-mask**, and it is not symmetry for its own sake: on aarch64 the
    /// SVC vector arrives with `DAIF.I` set and `exceptions.rs` asserts it is still set at
    /// `eret`, because `ELR_EL1`/`SPSR_EL1` are single registers and the write-back before
    /// `eret` is only atomic while interrupts are masked. x86's `sysretq` restores `IF`
    /// from the saved `RFLAGS`, so leaving it set there is harmless, and that is why
    /// `SYS_FUTEX` and `SYS_SCHED_YIELD` were a bare `irq::enable()` for four phases.
    ///
    /// They are therefore the first thing that broke when 8.9 routed aarch64's `svc` into
    /// this dispatcher: `test_elf_exec` passed, then `linux-smoke`'s `sched_yield` returned
    /// with `DAIF.I` clear and the kernel panicked in the exit tail — *loudly*, naming the
    /// invariant, which is the assertion earning its keep. `arch::aarch64::syscall::
    /// dispatch_native` has had exactly this helper, for exactly this reason, since 8.5b.
    ///
    /// A helper rather than a pair at each site, as there: a forgotten `disable()` becomes
    /// a panic far from the arm that forgot it.
    fn blocking<T>(body: impl FnOnce() -> T) -> T {
        crate::arch::irq::enable();
        let out = body();
        crate::arch::irq::disable();
        out
    }

    // Filesystem syscalls (read/write/open/openat/close/fstat/lseek/getdents64/
    // getcwd/chdir/newfstatat/…) are serviced by the VFS-backed `fs` module,
    // which owns those numbers (Phase 5.2). If it doesn't recognise the number,
    // fall through to the process/memory/misc table below.
    //
    // Wrapped in `blocking` since 8.9: every one of these can block on the ring-3
    // filesystem server, and on aarch64 a task that blocks with `DAIF.I` set is never
    // woken to be scheduled again. The native dispatcher wraps the same function for the
    // same reason (`arch::aarch64::syscall::dispatch_native`'s filesystem arm) — this is
    // the one place where the Linux path reaches blocking code that the native path had
    // already had to think about, so the two now agree.
    if let Some(r) = blocking(|| super::fs::dispatch(frame.nr(), frame)) {
        frame.set_ret(r);
        return;
    }
    let pid = crate::sched::current_process_id();
    match frame.nr() {
        SYS_WRITEV => frame.set_ret(sys_writev(frame.arg0(), frame.arg1(), frame.arg2())),
        SYS_BRK => frame.set_ret(sys_brk(pid, frame.arg0())),
        SYS_MMAP => frame.set_ret(sys_mmap(pid, frame.arg1(), frame.arg3(), frame.arg4())),
        // Accept mprotect/munmap as no-ops for now (W^X refinement + real unmap
        // are later work); returning success keeps allocators happy.
        SYS_MPROTECT | SYS_MUNMAP => frame.set_ret(0),
        // x86_64 only, and not merely absent from aarch64's table — `arch_prctl` *is* the
        // x86 TLS mechanism (`ARCH_SET_FS` writing `fs_base`). aarch64 keeps the thread
        // pointer in `TPIDR_EL0`, plumbed per task by 8.4, and sets it through `clone`'s
        // `tls` argument, so there is no syscall here to implement rather than one waiting
        // to be ported.
        #[cfg(target_arch = "x86_64")]
        SYS_ARCH_PRCTL => frame.set_ret(sys_arch_prctl(frame.arg0(), frame.arg1())),
        // isatty(): report "not a terminal" so stdio picks full buffering.
        SYS_IOCTL => frame.set_ret(err(ENOTTY)),
        // Threads + futex (Phase 5.3).
        SYS_CLONE => frame.set_ret(super::thread::sys_clone(frame)),
        // FUTEX_WAIT may block; see `blocking`.
        SYS_FUTEX => frame.set_ret(blocking(|| super::thread::sys_futex(frame))),
        SYS_SET_TID_ADDRESS => frame.set_ret(super::thread::sys_set_tid_address(frame.arg0())),
        SYS_GETTID => frame.set_ret(crate::sched::current_task_id() as u64),
        SYS_GETPID => frame.set_ret(pid.as_usize() as u64),
        // Everything runs as root (uid/gid 0) for now.
        SYS_GETUID | SYS_GETEUID | SYS_GETGID | SYS_GETEGID => frame.set_ret(0),
        // Signals are stubbed: accept sigaction/sigprocmask so runtimes proceed.
        // (Signal-handler *delivery* is deferred — see Phase 5.7 notes.)
        SYS_RT_SIGACTION | SYS_RT_SIGPROCMASK => frame.set_ret(0),
        // Capability isolation (Phase 5.7): a container holds no `SOCKET_FACTORY`
        // capability, and the Linux `socket()` ABI carries no capability handle to
        // present one. So `socket()` is an unconditional, *enforced* `-EPERM` —
        // a checked denial with a real Linux errno, not the `-ENOSYS` default.
        // (Reusing the native `socket::sys_socket` would be wrong twice over: its
        // `SockError` uses the native high-bit ABI, which Linux userspace misreads
        // as a huge valid fd, and it needs a cap handle the ABI can't supply.)
        SYS_SOCKET => frame.set_ret(err(EPERM)),
        // `kill(2)`: no cross-process signal capability exists, so a process may
        // only signal itself. `wait4(2)`: no parent/child linkage, so "no children".
        SYS_KILL => sys_kill(pid, frame.arg0(), frame.arg1(), frame.ret_mut()),
        SYS_WAIT4 => frame.set_ret(err(ECHILD)),
        SYS_CLOSE => frame.set_ret(0),
        SYS_CLOCK_GETTIME => frame.set_ret(sys_clock_gettime(frame.arg1())),
        SYS_GETRANDOM => frame.set_ret(sys_getrandom(frame.arg0(), frame.arg1())),
        SYS_SCHED_YIELD => {
            blocking(crate::sched::yield_now);
            frame.set_ret(0);
        }
        // `exit` terminates just the calling thread (honouring CLONE_CHILD_
        // CLEARTID so a joiner wakes); `exit_group` terminates the whole process.
        SYS_EXIT => super::thread::thread_exit(frame.arg0()),
        SYS_EXIT_GROUP => super::thread::exit_group(frame.arg0()),
        n => {
            crate::println!("[linux] ENOSYS: unimplemented syscall {}", n);
            frame.set_ret(err(ENOSYS));
        }
    }
}

/// `kill(pid, sig)` (Phase 5.7). ThemeliOS tracks no cross-process signal
/// capability, so a process may only signal **itself**:
/// - target ≠ self → `-EPERM` (we hold no right to signal another process);
/// - `sig == 0` (existence probe) on self → `0` (we're alive);
/// - fatal self-signal → terminate the whole thread group via `exit_group`,
///   recording the conventional `128 + signo` exit status (never returns).
///
/// Writes the result into `*ret` for the non-terminating paths. `ESRCH` is in the
/// errno set for completeness (a signal to a vanished target) but unreachable on
/// the self-only path.
fn sys_kill(current: crate::process::ProcessId, target: u64, sig: u64, ret: &mut u64) {
    if target as usize != current.as_usize() {
        *ret = err(EPERM);
        return;
    }
    if sig == 0 {
        *ret = 0;
        return;
    }
    // Fatal self-signal: never returns.
    super::thread::exit_group(128 + sig);
}

/// Write a Linux process's stdout/stderr (fd 1/2).
///
/// Routes to the calling container's per-container capture buffer (Phase 6.2, keyed by
/// container id so the log survives the process) and mirrors to the serial console. A
/// non-container Linux process just reaches serial.
///
/// **Arch-neutral as of 8.10, and 8.9 predicted this exactly.** It carried an aarch64 arm
/// that reached serial only, because `mod container` was x86-gated; 8.9 recorded that
/// un-gating the module "deletes this split" and that `test_container_logs` was the test
/// depending on it. It is deleted, and the prediction was confirmed by measurement rather
/// than taken on trust: the first arm64 run of 8.10, with the module un-gated but this
/// split still in place, failed with `test_container_logs: container stdout was not
/// captured` and nothing else touching logs.
pub(super) fn console_write(bytes: &[u8]) {
    let pid = crate::sched::current_process_id();
    crate::container::registry::write_stdout(pid, bytes);
}

/// `writev(fd, iov, iovcnt)` — gathered write of the `iovec[]` to fd 1/2.
fn sys_writev(fd: u64, iov: u64, iovcnt: u64) -> u64 {
    if fd != 1 && fd != 2 {
        return err(EBADF);
    }
    // Linux's own limit. It also keeps `count * 16` below from overflowing.
    if iovcnt > IOV_MAX {
        return err(EINVAL);
    }
    let count = iovcnt as usize;
    // Each iovec is { iov_base: u64, iov_len: u64 } (16 bytes).
    let table = match copy_from_user(iov, count * 16) {
        Some(t) => t,
        None => return err(EFAULT),
    };
    let mut total: u64 = 0;
    for i in 0..count {
        let base = u64::from_le_bytes(table[i * 16..i * 16 + 8].try_into().unwrap());
        let ilen = u64::from_le_bytes(table[i * 16 + 8..i * 16 + 16].try_into().unwrap()) as usize;
        if ilen == 0 {
            continue;
        }
        match copy_from_user(base, ilen) {
            Some(data) => {
                console_write(&data);
                total += ilen as u64;
            }
            None => return err(EFAULT),
        }
    }
    total
}

/// The most `brk` and `mmap` memory one process may hold, in pages: 64 MiB.
///
/// Without a limit, one container could take every frame in the machine. `munmap` and a
/// shrinking `brk` do not give pages back (see [`sys_brk`]), so this bounds what a process
/// has ever asked for, not what it is using now.
pub(crate) const MAX_ANON_PAGES: u64 = 64 * 1024 * 1024 / crate::mm::PAGE_SIZE;

/// Frames that `brk`, `mmap` and the ELF loader leave free for the kernel: 4 MiB.
///
/// The kernel does not survive running out: `ensure_table`, for one, panics. The per-process
/// limit cannot prevent that by itself, because several containers can each stay inside it.
const ANON_RESERVE_FRAMES: usize = 1024;

/// Test-only replacement for [`ANON_RESERVE_FRAMES`] (0 means "use the constant"), so that a
/// test can make memory run out part way through a request without using it all up.
#[cfg(feature = "test")]
pub static TEST_RESERVE_FRAMES: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// How many frames `brk` and `mmap` must leave free.
fn reserve_frames() -> usize {
    #[cfg(feature = "test")]
    {
        let forced = TEST_RESERVE_FRAMES.load(core::sync::atomic::Ordering::SeqCst);
        if forced != 0 {
            return forced;
        }
    }
    ANON_RESERVE_FRAMES
}

/// Allocate a frame on behalf of a user process, unless that would dip into the frames kept
/// for the kernel ([`ANON_RESERVE_FRAMES`]).
///
/// Call it once per page, not once up front: page tables come out of the same pool.
pub(crate) fn frame_above_reserve() -> Option<crate::mm::addr::PhysAddr> {
    if crate::mm::frame::free_frame_count() <= reserve_frames() {
        return None;
    }
    crate::mm::frame::allocate_frame()
}

/// Round a byte count up to whole pages. `None` if that overflows.
fn pages_for(len: u64) -> Option<u64> {
    Some(len.checked_add(crate::mm::PAGE_SIZE - 1)? / crate::mm::PAGE_SIZE)
}

/// Map `pages` fresh, zeroed, user pages at `vaddr` in process `pid` with `flags`.
///
/// **All or nothing.** If memory runs out part way, the pages already mapped are unmapped
/// and freed before this returns `false`. The caller then leaves its own bookkeeping alone,
/// so the next request covers the same addresses again, and `map_page` panics on an address
/// that is already mapped.
fn map_anon_pages(pid: process::ProcessId, vaddr: u64, pages: u64, flags: PageFlags) -> bool {
    let page = crate::mm::PAGE_SIZE;
    for i in 0..pages {
        let Some(phys) = frame_above_reserve() else {
            unmap_anon_pages(pid, vaddr, i);
            return false;
        };
        // SAFETY: fresh HHDM-mapped frame, exclusively owned.
        unsafe {
            core::ptr::write_bytes(phys.to_virt().as_mut_ptr::<u8>(), 0, page as usize);
        }
        let ok = process::with_address_space(pid, |a| {
            a.map_page(VirtAddr::new(vaddr + i * page), phys, flags | PageFlags::OWNED);
        })
        .is_some();
        if !ok {
            crate::mm::frame::deallocate_frame(phys);
            return false;
        }
    }
    true
}

/// Undo the first `pages` pages of a [`map_anon_pages`] call that could not finish.
fn unmap_anon_pages(pid: process::ProcessId, vaddr: u64, pages: u64) {
    process::with_address_space(pid, |a| {
        for i in 0..pages {
            if let Some(phys) = a.unmap_page(VirtAddr::new(vaddr + i * crate::mm::PAGE_SIZE)) {
                crate::mm::frame::deallocate_frame(phys);
            }
        }
    });
}

/// Zero the mapped user bytes `[lo, hi)` of process `pid`, through the HHDM.
fn zero_user_range(pid: process::ProcessId, lo: u64, hi: u64) {
    let page = crate::mm::PAGE_SIZE;
    process::with_address_space(pid, |a| {
        let mut at = lo;
        while at < hi {
            let base = at & !(page - 1);
            let end = hi.min(base + page);
            if let Some(phys) = a.translate(VirtAddr::new(base)) {
                // SAFETY: `phys` is the frame this process has mapped at `base`, reachable
                // through the HHDM, and `[at, end)` stays inside that one page.
                unsafe {
                    core::ptr::write_bytes(
                        phys.to_virt().as_mut_ptr::<u8>().add((at - base) as usize),
                        0,
                        (end - at) as usize,
                    );
                }
            }
            at = end;
        }
    });
}

/// `brk(addr)` — grow/query the program break. Returns the (possibly new) break;
/// on failure, returns the *current* break unchanged (the Linux contract).
///
/// Shrinking keeps the pages mapped, and `LinuxMem::brk_top` remembers how far they reach, so
/// growing again maps only what is missing. The bytes given up are zeroed on the way down,
/// because a program may assume that memory it gets from `brk` reads as zero.
///
/// `addr` is whatever userspace passed. The break and the limit are the only values it is
/// compared with before any arithmetic, so no value of it can overflow.
pub(crate) fn sys_brk(pid: process::ProcessId, addr: u64) -> u64 {
    let page = crate::mm::PAGE_SIZE;
    let Some(mut mem) = process::linux_mem(pid) else {
        return 0;
    };
    // Query, or an out-of-range request → no change.
    if addr < LINUX_BRK_BASE || addr > LINUX_BRK_BASE + MAX_ANON_PAGES * page {
        return mem.brk;
    }
    if addr < mem.brk {
        zero_user_range(pid, addr, mem.brk);
    }
    let new_top = (addr + page - 1) & !(page - 1);
    if new_top > mem.brk_top {
        let pages = (new_top - mem.brk_top) / page;
        let flags =
            PageFlags::PRESENT | PageFlags::USER | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;
        if mem.anon_pages + pages > MAX_ANON_PAGES
            || !map_anon_pages(pid, mem.brk_top, pages, flags)
        {
            return mem.brk; // over the limit or out of memory: the break does not move
        }
        mem.brk_top = new_top;
        mem.anon_pages += pages;
    }
    mem.brk = addr;
    process::set_linux_mem(pid, mem);
    addr
}

/// `mmap(_, len, _, flags, _, _)` — anonymous private mappings only (5.1). Uses a
/// per-process upward bump allocator; ignores the hint address.
///
/// `-ENOMEM` for a length that overflows, that would take the process past
/// [`MAX_ANON_PAGES`], or that the machine has no memory for.
pub(crate) fn sys_mmap(pid: process::ProcessId, len: u64, flags: u64, _fd: u64) -> u64 {
    if flags & MAP_ANONYMOUS == 0 {
        // File-backed mmap is 5.3.
        return err(ENOSYS);
    }
    if len == 0 {
        return err(EINVAL);
    }
    let Some(mut mem) = process::linux_mem(pid) else {
        return err(ENOMEM);
    };
    let pages = match pages_for(len) {
        Some(p) if p <= MAX_ANON_PAGES - mem.anon_pages => p,
        _ => return err(ENOMEM),
    };
    let base = mem.mmap_next;
    let pflags = PageFlags::PRESENT | PageFlags::USER | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;
    if !map_anon_pages(pid, base, pages, pflags) {
        return err(ENOMEM);
    }
    mem.mmap_next = base + pages * crate::mm::PAGE_SIZE;
    mem.anon_pages += pages;
    process::set_linux_mem(pid, mem);
    base
}

// x86_64 only. `arch_prctl` *is* the x86 TLS mechanism, and its body reads and writes
// `IA32_FS_BASE` through `sched::{set_current_fs_base, current_fs_base}`, which are
// themselves x86-only — aarch64 keeps the thread pointer in `TPIDR_EL0` instead. The
// dispatcher arm that calls this is `cfg`'d to match; see `linux::nr`.
#[cfg(target_arch = "x86_64")]
/// `arch_prctl(code, addr)` — set/get the `%fs` base for Linux TLS.
fn sys_arch_prctl(code: u64, addr: u64) -> u64 {
    match code {
        ARCH_SET_FS => {
            crate::sched::set_current_fs_base(addr);
            0
        }
        ARCH_GET_FS => {
            // Read back the current task's fs base into *addr.
            let base = crate::sched::current_fs_base();
            if !user_range_ok(addr, 8) || !copy_to_user(addr, &base.to_le_bytes()) {
                return err(EFAULT);
            }
            0
        }
        _ => err(EINVAL),
    }
}

/// `clock_gettime(_, timespec*)` — fills a `struct timespec { i64 sec; i64 nsec }`
/// from the kernel's millisecond uptime.
fn sys_clock_gettime(ts_ptr: u64) -> u64 {
    let ms = crate::arch::time::tick_count().wrapping_mul(10);
    let sec = (ms / 1000) as i64;
    let nsec = ((ms % 1000) * 1_000_000) as i64;
    let mut buf = [0u8; 16];
    buf[0..8].copy_from_slice(&sec.to_le_bytes());
    buf[8..16].copy_from_slice(&nsec.to_le_bytes());
    if !user_range_ok(ts_ptr, 16) || !copy_to_user(ts_ptr, &buf) {
        return err(EFAULT);
    }
    0
}

/// `getrandom(buf, len, _)` — fills `buf` with pseudo-random bytes. A small
/// splitmix64 seeded from the uptime tick; good enough for a stack canary /
/// ASLR seed, not for cryptography (a real CSPRNG is later work).
fn sys_getrandom(buf: u64, len: u64) -> u64 {
    let n = len as usize;
    if n == 0 {
        return 0;
    }
    if !user_range_ok(buf, n) {
        return err(EFAULT);
    }
    let mut state = crate::arch::time::tick_count().wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ buf;
    let mut out = alloc::vec![0u8; n];
    for chunk in out.chunks_mut(8) {
        // splitmix64
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    if !copy_to_user(buf, &out) {
        return err(EFAULT);
    }
    n as u64
}
