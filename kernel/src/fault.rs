//! Ring-3 fault recovery: a userspace fault kills the faulting task, not the node.
//!
//! # What this replaces (Phase 9.2)
//!
//! Until 9.2, a CPU exception raised by userspace halted the machine on both
//! architectures. amd64's `idt.rs` returned only for `#BP` and otherwise printed
//! `FATAL — halting CPU` and looped on `cli; hlt` — with the faulting privilege level
//! *printed* and never tested in the decision. aarch64's handler serviced `svc` from EL0
//! and `brk` from EL1, and every other synchronous exception from a lower EL fell through
//! `_ => {}` to `panic!`. So one bad pointer in one container took the node down, and
//! every isolation test in the suite had to assert a software clamp that fires *before*
//! the hardware would — because letting the hardware fire was fatal.
//!
//! # The shape of recovery
//!
//! Each architecture's exception handler decides whether the exception was raised by
//! userspace, using a predicate that is exact for every vector it can see:
//!
//! * **amd64:** `frame.cs & 3 == 3` — the CPL the CPU pushed. *Not* the page-fault error
//!   code's U/S bit, which is meaningful for `#PF` only (`#UD` pushes no error code; a
//!   `#GP`'s code is a selector index whose bit 2 is part of the index).
//! * **aarch64:** the vector slot (8, "lower EL, AArch64, synchronous"), checked before the
//!   exception class, as `exceptions.rs` already does for `svc`.
//!
//! On a match it calls [`kill_current_for_fault`], which:
//!
//! 1. marks the current task `Dead` through [`sched::kill_current_from_exception`] —
//!    not through `sched::kill_task`, which refuses the current task and returns `false`
//!    silently, the kind of value a diverging handler path ignores, leaving the task
//!    runnable to re-fault forever;
//! 2. records the fault ([`fault_records`]) and bumps [`faults_recovered`];
//! 3. hands the task's process to the **reaper** task, which calls
//!    `process::destroy_process` once a *different* task is current — it cannot run here,
//!    because the handler is standing on the dying task's kernel stack and, on amd64,
//!    still translating through its page tables;
//! 4. calls `schedule()`, and **panics if that ever returns**: a dead task resumed in
//!    ring 3 would re-fault immediately, a storm in which the recovery counter climbs and
//!    every "the node is still alive" check passes.
//!
//! # Why taking locks here is sound — and only here
//!
//! The kill path takes the scheduler, process-table, serial and this module's locks.
//! That is sound *because* the predicate is exact: code running in ring 3 / EL0 holds no
//! kernel lock, so none of them can be held by the interrupted context. A kernel fault
//! misclassified as a user fault while `SCHEDULER` is held would deadlock inside the
//! handler with nothing printed — which is the concrete reason the plan rejected the
//! page-fault-only `code & 4` predicate (a kernel `#GP` on an odd selector index reads as
//! "user" through it).
//!
//! # Why the counter is a plain static, not per-CPU state
//!
//! amd64's `isr_common` does not `swapgs`, so on the user-fault path the GS base is
//! **the user's**. A `gs:`-relative per-CPU counter would be a kernel write through an
//! attacker-chosen base. Nothing on this path uses `gs:`, and `FAULTS_RECOVERED` is an
//! ordinary static so that stays true. (`schedule()` rewrites both GS base MSRs on every
//! switch — the Phase 4.5 fix — so the next task is unaffected.)
//!
//! # Tasks with no process
//!
//! The aarch64 bare-EL0 self-tests (`user_selftest`, `el0_ipc`, the soak) drop to EL0 in
//! tasks owned by the kernel process, with address spaces they own and free themselves.
//! A fault from one of those kills the task and stops there: there is no process to tear
//! down, and tearing down PID 0 is refused anyway.
//!
//! # What 9.2 deliberately does not do
//!
//! Recording an exit status, telling the container registry, auditing the kill, and the
//! per-resource teardown inventory are Phase 9.3. A fault-killed container's process is
//! destroyed here, but `docker ps` is not yet told.

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::process::ProcessId;
use crate::sched::{self, task::TaskId};
use crate::sync::InterruptMutex;

/// Number of userspace faults that were recovered from by killing the faulting task.
///
/// Bumped **only** on the ring-3 recovery path, and once per fault. The suite asserts it
/// rises by *exactly* the number of faults a test provokes — not `>=`, because a task that
/// re-faults forever satisfies `>=` while the node is unusable.
static FAULTS_RECOVERED: AtomicUsize = AtomicUsize::new(0);

/// How many userspace faults have been recovered since boot. See [`FAULTS_RECOVERED`].
#[cfg_attr(not(feature = "test"), allow(dead_code))] // read by the suite
pub fn faults_recovered() -> usize {
    FAULTS_RECOVERED.load(Ordering::SeqCst)
}

/// What kind of userspace fault was taken, in architecture-neutral terms.
///
/// Coarse on purpose: the suite needs to tell "a bad memory access" from "an instruction
/// the CPU refused", and the raw vector or exception class is carried alongside for
/// anything finer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultClass {
    /// A load, store or fetch the MMU refused: amd64 `#PF`, aarch64 data/instruction
    /// abort from a lower EL.
    Memory,
    /// An instruction the CPU would not execute: amd64 `#UD`, aarch64 EC `0x00`
    /// (unknown reason — what `udf` raises).
    Instruction,
    /// Any other userspace-reachable exception: protection, alignment, arithmetic,
    /// floating point, a trapped system-register access, a breakpoint.
    Other,
}

/// One recovered fault, as recorded for the suite to read back.
#[derive(Debug, Clone, Copy)]
pub struct FaultRecord {
    /// The task that faulted and was killed.
    pub task: TaskId,
    /// The process it belonged to (`ProcessId::KERNEL` for a bare-EL0 task).
    pub pid: ProcessId,
    /// Architecture-neutral classification.
    pub class: FaultClass,
    /// The raw cause: the amd64 vector number, or the aarch64 exception class (`ESR.EC`).
    pub raw: u64,
    /// The faulting instruction's address.
    pub pc: u64,
    /// The faulting data address where the architecture reports one (`CR2`, `FAR_EL1`),
    /// else 0.
    pub addr: u64,
}

/// Capacity of the record ring. The suite reads records back right after provoking them,
/// so this only has to outlast one test; older entries are overwritten.
const RECORD_SLOTS: usize = 16;

/// Recent fault records: a fixed ring plus the next write index.
///
/// A fixed array rather than a `Vec`, so the handler path does not allocate. Allocation
/// would be sound here (ring 3 holds no heap lock), but a record that cannot fail to be
/// written is one less thing to reason about in an exception handler.
static RECORDS: InterruptMutex<([Option<FaultRecord>; RECORD_SLOTS], usize)> =
    InterruptMutex::new(([None; RECORD_SLOTS], 0));

/// Every fault record still held, oldest first.
#[cfg_attr(not(feature = "test"), allow(dead_code))] // read back by the suite
pub fn fault_records() -> alloc::vec::Vec<FaultRecord> {
    let guard = RECORDS.lock();
    let (slots, next) = &*guard;
    (0..RECORD_SLOTS)
        .filter_map(|i| slots[(next + i) % RECORD_SLOTS])
        .collect()
}

/// The most recent record for a fault in process `pid`, if still held.
///
/// Keyed by process rather than task on purpose: the test that provokes a fault learns its
/// process id from `spawn_server` synchronously, but the task can be scheduled, fault and
/// be reaped before the test reads the process's task list back — preemption is live.
#[cfg_attr(not(feature = "test"), allow(dead_code))] // read back by the suite
pub fn record_for_process(pid: ProcessId) -> Option<FaultRecord> {
    fault_records().into_iter().rev().find(|r| r.pid == pid)
}

/// Kill the current task because it took a fault in userspace, and never return.
///
/// # Contract
///
/// Call **only** from an exception handler, **only** for an exception the CPU raised
/// while executing userspace (amd64 CPL 3, aarch64 a lower-EL synchronous slot), and with
/// interrupts masked — which both vectors guarantee on entry. The module docs explain why
/// each of those conditions is what makes the locks taken here safe.
pub fn kill_current_for_fault(class: FaultClass, raw: u64, pc: u64, addr: u64) -> ! {
    let (task, pid) = sched::kill_current_from_exception();

    {
        let mut guard = RECORDS.lock();
        let (slots, next) = &mut *guard;
        slots[*next] = Some(FaultRecord { task, pid, class, raw, pc, addr });
        *next = (*next + 1) % RECORD_SLOTS;
    }
    FAULTS_RECOVERED.fetch_add(1, Ordering::SeqCst);

    // Deliberately avoids the words the test harness treats as fatal: this line is the
    // node *surviving*, and a harness that matched it would turn recovery into failure.
    crate::println!(
        "[fault] userspace {:?} fault (raw {:#x}) in task {} ({}) at pc {:#x}, addr {:#x} \
         — task killed, node continues",
        class, raw, task, pid, pc, addr
    );

    if pid != ProcessId::KERNEL {
        queue_for_reaping(pid);
    }

    sched::schedule();

    // `schedule()` returns only when it picks the current task again, and a `Dead` task
    // is never re-queued — so this is unreachable unless that invariant broke. Falling
    // through instead would `iretq`/`eret` a dead task back into the instruction that
    // faulted: a silent fault storm. `exit_current_task` guards its own path the same way.
    panic!("fault-killed task {} was resumed by schedule()", task);
}

// ---------------------------------------------------------------------------------------
// The reaper
// ---------------------------------------------------------------------------------------

/// Sentinel for "no reaper task spawned yet".
const NO_REAPER: usize = usize::MAX;

/// Task id of the reaper, or [`NO_REAPER`].
static REAPER: AtomicUsize = AtomicUsize::new(NO_REAPER);

/// Processes whose faulting task was killed and that are waiting for `destroy_process`.
///
/// A fixed ring, like [`RECORDS`], so the handler does not allocate. If it ever fills, the
/// process is left undestroyed with a message rather than the handler failing: a leaked
/// process is recoverable state, a fault inside the fault handler is not.
static PENDING: InterruptMutex<([Option<ProcessId>; RECORD_SLOTS], usize, usize)> =
    InterruptMutex::new(([None; RECORD_SLOTS], 0, 0));

/// Queue `pid` for teardown and wake the reaper.
fn queue_for_reaping(pid: ProcessId) {
    let queued = {
        let mut guard = PENDING.lock();
        let (slots, head, len) = &mut *guard;
        if *len == RECORD_SLOTS {
            false
        } else {
            slots[(*head + *len) % RECORD_SLOTS] = Some(pid);
            *len += 1;
            true
        }
    };
    if !queued {
        crate::println!("[fault] reaper queue full — {} left for later teardown", pid);
    }
    match REAPER.load(Ordering::SeqCst) {
        NO_REAPER => crate::println!(
            "[fault] no reaper task is running — {} will not be torn down",
            pid
        ),
        id => sched::wake_task(id),
    }
}

/// Take the oldest queued process, if any.
fn dequeue() -> Option<ProcessId> {
    let mut guard = PENDING.lock();
    let (slots, head, len) = &mut *guard;
    if *len == 0 {
        return None;
    }
    let pid = slots[*head].take();
    *head = (*head + 1) % RECORD_SLOTS;
    *len -= 1;
    pid
}

/// Spawn the reaper task. Idempotent; call once per boot path, after `process::init` and
/// before anything can create a userspace process.
///
/// A task rather than a hook in `schedule()`: `destroy_process` takes the process table and
/// then the scheduler lock (through `kill_task`), and `schedule()` already holds the
/// scheduler lock. A task is "a different task is current" by construction.
pub fn init() {
    if REAPER.load(Ordering::SeqCst) != NO_REAPER {
        return;
    }
    let id = sched::spawn("reaper", reaper_entry);
    // Listed under PID 0 like the other kernel tasks, so `procs` accounts for it.
    crate::process::assign_task_to_kernel(id);
    REAPER.store(id, Ordering::SeqCst);
}

/// The reaper's body: destroy queued processes, then block until woken.
fn reaper_entry() {
    loop {
        while let Some(pid) = dequeue() {
            // `destroy_process` kills any sibling tasks still alive, then frees the
            // address space — after moving the CPU off it if it is still installed, which
            // it usually is: switching from the dead task to this kernel task does not
            // touch CR3 / TTBR0. See `AddressSpace::destroy`.
            if !crate::process::destroy_process(pid) {
                crate::println!("[fault] reaper: {} was already gone", pid);
            }
        }

        // Check-then-block with interrupts masked, so a fault queued between the empty
        // check and the block cannot be lost: on one core nothing else runs in between,
        // and `block_current_task` re-masks (a no-op) and only unmasks after waking.
        crate::arch::irq::disable();
        let empty = PENDING.lock().2 == 0;
        if empty {
            sched::block_current_task();
        } else {
            crate::arch::irq::enable();
        }
    }
}
