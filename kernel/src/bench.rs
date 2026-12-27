//! Counters and measured workloads for `cargo xtask bench`.
//!
//! # Counts, not times
//!
//! Under an emulator a duration mostly measures the host: how busy it is, and how much of the
//! guest's code has already been translated. How many IPC messages a container start sends does
//! not depend on any of that. It is the same on every machine until the kernel changes, so a
//! later run can be compared with an earlier one exactly.
//!
//! # How it runs
//!
//! `kmain` calls [`run`] where a test kernel would run its suite. Each workload runs once
//! without being reported, since the first run also pays for things like creating directories on
//! the disk, and then [`ROUNDS`] times with one line printed for each:
//!
//! ```text
//! [bench] ipc round=1 ipc=100 syscalls=0 yields=0 frames=16 switches=101 timer_switches=0
//! ```
//!
//! `xtask` reads those lines, and marks a metric unusable if any two rounds disagree. The
//! workloads come in two groups with a line printed after each, because `xtask` boots this
//! kernel twice. Context switches repeat only when QEMU derives the guest's clock from the
//! number of instructions executed (`-icount`), and that boot is stopped after the first group.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::ipc::{self, IpcMessage};
use crate::process::{self, embedded, ProcessId};
use crate::test_runner::{await_server_ready, bring_up_ext2_mount, make_tar};
use crate::{container, fs, mm, println, sched};

/// Reported rounds of every workload.
const ROUNDS: usize = 5;

/// `EXIT_OK` in `servers/load-smoke`.
const LOAD_EXIT_OK: u64 = 42;

// --- Counters ---

/// Messages given to `ipc_send`, `ipc_call` and `ipc_reply`. A call and its reply are two.
static IPC_MESSAGES: AtomicU64 = AtomicU64::new(0);
/// System calls other than yields.
static SYSCALLS: AtomicU64 = AtomicU64::new(0);
/// Calls that only give up the CPU. Counted apart from the rest because programs yield while
/// they wait, so how often depends on timing.
static YIELDS: AtomicU64 = AtomicU64::new(0);
/// Physical frames handed out. Frames given back are not subtracted.
static FRAMES: AtomicU64 = AtomicU64::new(0);
/// The fewest free frames there have been since this was last reset.
static LOWEST_FREE: AtomicUsize = AtomicUsize::new(usize::MAX);
/// Context switches, for any reason.
static SWITCHES: AtomicU64 = AtomicU64::new(0);
/// Context switches made by the timer interrupt rather than by the running task.
static TIMER_SWITCHES: AtomicU64 = AtomicU64::new(0);
/// Set by the timer interrupt just before it calls `schedule`. Interrupts stay masked from
/// there to the switch, so nothing else can see it set.
static FROM_TIMER: AtomicBool = AtomicBool::new(false);

/// Count one IPC message.
pub fn count_ipc_message() {
    IPC_MESSAGES.fetch_add(1, Ordering::Relaxed);
}

/// Count one system call of the running process.
pub fn count_syscall(nr: u64) {
    // The two ABIs number their calls differently, so the process decides what `nr` means.
    let yield_nr = match process::personality(sched::current_process_id()) {
        process::Personality::Linux => crate::linux::nr::SYS_SCHED_YIELD,
        process::Personality::Native => crate::arch::syscall::abi::SYS_YIELD,
    };
    let counter = if nr == yield_nr { &YIELDS } else { &SYSCALLS };
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Count `count` frames being handed out, which leaves `free` of them.
pub fn count_frames(count: usize, free: usize) {
    FRAMES.fetch_add(count as u64, Ordering::Relaxed);
    LOWEST_FREE.fetch_min(free, Ordering::Relaxed);
}

/// Note that the timer interrupt is about to call `schedule`.
pub fn enter_timer_schedule() {
    FROM_TIMER.store(true, Ordering::Relaxed);
}

/// Note that `schedule` was entered, and return whether the timer called it. Called whether
/// or not a switch follows, so that the flag cannot be left set for a later caller.
pub fn take_timer_schedule() -> bool {
    FROM_TIMER.swap(false, Ordering::Relaxed)
}

/// Count one context switch.
pub fn count_switch(from_timer: bool) {
    SWITCHES.fetch_add(1, Ordering::Relaxed);
    if from_timer {
        TIMER_SWITCHES.fetch_add(1, Ordering::Relaxed);
    }
}

/// The value of every counter at one moment.
struct Counts {
    ipc: u64,
    syscalls: u64,
    yields: u64,
    frames: u64,
    switches: u64,
    timer_switches: u64,
    heap_frames: u64,
}

impl Counts {
    /// Read the counters.
    fn now() -> Self {
        Self {
            ipc: IPC_MESSAGES.load(Ordering::Relaxed),
            syscalls: SYSCALLS.load(Ordering::Relaxed),
            yields: YIELDS.load(Ordering::Relaxed),
            frames: FRAMES.load(Ordering::Relaxed),
            switches: SWITCHES.load(Ordering::Relaxed),
            timer_switches: TIMER_SWITCHES.load(Ordering::Relaxed),
            heap_frames: mm::heap::total_size() as u64 / mm::PAGE_SIZE,
        }
    }

    /// Forget the context switches so far, and start counting them straight after a tick.
    ///
    /// A workload calls this when its tasks are ready to go. What follows is then shorter than
    /// the time to the next tick, so the timer never interrupts it. Creating the tasks is not:
    /// on arm64 that alone takes several ticks.
    fn restart_switches(&mut self) {
        next_tick();
        self.switches = SWITCHES.load(Ordering::Relaxed);
        self.timer_switches = TIMER_SWITCHES.load(Ordering::Relaxed);
    }

    /// Print what has been counted since `self`.
    ///
    /// Frames the kernel heap took to grow are left out. It grows in large steps, so they
    /// would all be charged to whichever round happened to cross the limit.
    fn report(&self, workload: &str, round: usize) {
        let now = Self::now();
        println!(
            "[bench] {} round={} ipc={} syscalls={} yields={} frames={} switches={} timer_switches={}",
            workload,
            round,
            now.ipc - self.ipc,
            now.syscalls - self.syscalls,
            now.yields - self.yields,
            (now.frames - self.frames) - (now.heap_frames - self.heap_frames),
            now.switches - self.switches,
            now.timer_switches - self.timer_switches,
        );
    }
}

// --- Running ---

/// Run every workload, print the results and stop. Called by `kmain` in place of the tests.
pub fn run() -> ! {
    if let Err(reason) = run_all() {
        println!("[bench] FAILED: {}", reason);
    }
    // `xtask` stops QEMU when it reads the last line, so there is no verdict to report here.
    loop {
        crate::arch::irq::halt();
    }
}

/// The body of [`run`].
fn run_all() -> Result<(), &'static str> {
    println!("[bench] started");
    for (name, workload) in [
        ("scheduler", scheduler as fn(&mut Counts) -> Result<(), &'static str>),
        ("ipc", ipc_round_trips),
        ("server_start", server_start),
    ] {
        for round in 0..=ROUNDS {
            let mut before = Counts::now();
            workload(&mut before)?;
            if round > 0 {
                before.report(name, round);
            }
        }
    }
    for round in 1..=ROUNDS {
        fairness(round)?;
    }
    println!("[bench] short workloads done");

    let mount = bring_up_ext2_mount("ext2-disk-bench", "ext2-bench")?;
    let loads = [
        ("container_start", bundle(&["exit"], embedded::FAULT_SMOKE), 1),
        ("container_memory", bundle(&["memory"], embedded::LOAD_SMOKE), 1),
        ("container_files", bundle(&["files"], embedded::LOAD_SMOKE), 1),
        ("containers_together", bundle(&["together"], embedded::LOAD_SMOKE), 3),
    ];
    for round in 0..=ROUNDS {
        // The whole group makes one round here, so that the peak covers all of it.
        settle();
        let free = mm::frame::free_frame_count();
        LOWEST_FREE.store(free, Ordering::Relaxed);
        for (name, bundle, count) in &loads {
            settle();
            let before = Counts::now();
            let heap = containers(bundle, *count, mount)?;
            if round > 0 {
                before.report(name, round);
                println!("[bench] {} round={} heap_bytes={}", name, round, heap);
            }
        }
        if round > 0 {
            let peak = free.saturating_sub(LOWEST_FREE.load(Ordering::Relaxed)) as u64;
            println!("[bench] all_containers round={} peak_bytes={}", round, peak * mm::PAGE_SIZE);
        }
    }
    println!("[bench] all workloads done");
    Ok(())
}

/// Wait for the next timer tick.
fn next_tick() {
    let start = crate::arch::time::tick_count();
    while crate::arch::time::tick_count() == start {
        crate::arch::irq::halt();
    }
}

/// Let the scheduler free the stacks of tasks that have ended. It does that the next few times
/// it runs, and until then they would count towards the next workload's peak.
fn settle() {
    for _ in 0..5 {
        next_tick();
    }
}

// --- Short workloads ---

/// Five tasks that each give up the CPU ten times.
fn scheduler(counts: &mut Counts) -> Result<(), &'static str> {
    const TASKS: usize = 5;
    static GO: AtomicBool = AtomicBool::new(false);
    static FINISHED: AtomicUsize = AtomicUsize::new(0);

    fn task() {
        while !GO.load(Ordering::SeqCst) {
            sched::yield_now();
        }
        for _ in 0..10 {
            sched::yield_now();
        }
        FINISHED.fetch_add(1, Ordering::SeqCst);
    }

    GO.store(false, Ordering::SeqCst);
    FINISHED.store(0, Ordering::SeqCst);
    for _ in 0..TASKS {
        sched::spawn("bench-sched", task);
    }
    counts.restart_switches();
    GO.store(true, Ordering::SeqCst);
    yield_until(|| FINISHED.load(Ordering::SeqCst) == TASKS, "scheduler: a task did not finish")
}

/// Fifty calls to a task that replies with what it was sent.
fn ipc_round_trips(counts: &mut Counts) -> Result<(), &'static str> {
    const CALLS: u64 = 50;
    static ENDPOINT: AtomicU64 = AtomicU64::new(0);

    fn echo() {
        let endpoint = ENDPOINT.load(Ordering::SeqCst);
        for _ in 0..CALLS {
            let Ok(message) = ipc::ipc_receive(endpoint) else { return };
            let _ = ipc::ipc_reply(endpoint, message.reply_token, IpcMessage::new(message.words));
        }
    }

    let endpoint = ipc::create_endpoint("bench-echo");
    ENDPOINT.store(endpoint, Ordering::SeqCst);
    sched::spawn("bench-echo", echo);
    await_server_ready(endpoint, "ipc: the echo task never became ready")?;
    counts.restart_switches();
    for i in 0..CALLS {
        let reply = ipc::ipc_call(endpoint, IpcMessage::new([i, 0, 0, 0]), 0)
            .map_err(|_| "ipc: a call failed")?;
        if reply.words[0] != i {
            return Err("ipc: the wrong reply came back");
        }
    }
    Ok(())
}

/// Start a userspace server, call it once and tear it down.
fn server_start(_: &mut Counts) -> Result<(), &'static str> {
    use crate::process::server::{spawn_server, ServerConfig};

    let endpoint = ipc::create_endpoint("bench-server");
    let pid = spawn_server(ServerConfig {
        name: "echo-server",
        binary: embedded::ECHO_SERVER,
        fs_endpoint: endpoint,
        block_endpoint: 0,
        shared: None,
        client_shared: None,
        heap_bytes: 256 * 1024,
        arg0: 0,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });
    await_server_ready(endpoint, "server_start: the server never became ready")?;
    let reply = ipc::ipc_call(endpoint, IpcMessage::new([10, 0, 0, 0]), 0)
        .map_err(|_| "server_start: the call failed")?;
    if reply.words[0] != 11 {
        return Err("server_start: the wrong reply came back");
    }
    // The reply arrives before the server has asked for its next message, and that is a
    // system call too.
    await_server_ready(endpoint, "server_start: the server did not carry on")?;
    process::destroy_process(pid);
    Ok(())
}

/// Three tasks that never give up the CPU, and how evenly the timer shares it among them.
///
/// A task's share is the number of different ticks it saw while running, so it is a count
/// too. Reported as the smallest and largest of the three.
fn fairness(round: usize) -> Result<(), &'static str> {
    const TICKS: u64 = 40;
    static RUNNING: AtomicBool = AtomicBool::new(false);
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    static STOPPED: AtomicUsize = AtomicUsize::new(0);
    static SEEN: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

    fn spin() {
        let seen = &SEEN[NEXT.fetch_add(1, Ordering::SeqCst)];
        let mut last = u64::MAX;
        while RUNNING.load(Ordering::SeqCst) {
            let now = crate::arch::time::tick_count();
            if now != last {
                last = now;
                seen.fetch_add(1, Ordering::SeqCst);
            }
        }
        STOPPED.fetch_add(1, Ordering::SeqCst);
    }

    NEXT.store(0, Ordering::SeqCst);
    STOPPED.store(0, Ordering::SeqCst);
    SEEN.iter().for_each(|s| s.store(0, Ordering::SeqCst));
    RUNNING.store(true, Ordering::SeqCst);

    next_tick();
    for _ in &SEEN {
        sched::spawn("bench-spin", spin);
    }
    // This task is a fourth in the queue. It halts through its own turns.
    let end = crate::arch::time::tick_count() + TICKS;
    while crate::arch::time::tick_count() < end {
        crate::arch::irq::halt();
    }
    let seen = SEEN.each_ref().map(|s| s.load(Ordering::SeqCst));
    RUNNING.store(false, Ordering::SeqCst);
    yield_until(|| STOPPED.load(Ordering::SeqCst) == SEEN.len(), "fairness: a task did not stop")?;

    println!(
        "[bench] fairness round={} min_ticks={} max_ticks={}",
        round,
        seen.iter().min().unwrap(),
        seen.iter().max().unwrap(),
    );
    Ok(())
}

// --- Container workloads ---

/// Build an image that runs `binary` as `/init` with `args`.
fn bundle(args: &[&str], binary: &[u8]) -> Vec<u8> {
    let mut entrypoint = String::from("\"/init\"");
    for arg in args {
        entrypoint += &alloc::format!(",\"{arg}\"");
    }
    let config = alloc::format!(
        r#"{{"config":{{"Entrypoint":[{entrypoint}],"Env":["PATH=/bin"],"WorkingDir":"/"}}}}"#
    );
    let layer = make_tar(&[("init", binary, b'0')]);
    make_tar(&[
        ("manifest.json", br#"[{"Config":"config.json","Layers":["layer.tar"]}]"#, b'0'),
        ("config.json", config.as_bytes(), b'0'),
        ("layer.tar", &layer, b'0'),
    ])
}

/// Create `count` containers from one image, run them at the same time, wait for all of them
/// to exit and tear them down. Returns how much kernel heap they were using when they exited.
fn containers(bundle: &[u8], count: usize, mount: u64) -> Result<u64, &'static str> {
    let server = fs::mount_endpoint(mount).ok_or("containers: the mount is gone")?;
    // Between requests the filesystem server is waiting to receive. Making sure of that at
    // both ends keeps its last system call out of the next workload's count.
    await_server_ready(server, "containers: the filesystem server is not ready")?;
    let heap = mm::heap::used();

    let mut pids: Vec<ProcessId> = Vec::new();
    for i in 0..count {
        let base = alloc::format!("/c/bench{i}");
        let (pid, _) = container::create_confined(bundle, mount, Some(&base))
            .map_err(|_| "containers: could not create one")?;
        pids.push(pid);
    }
    for pid in &pids {
        container::start(*pid);
    }
    for pid in &pids {
        yield_until(|| process::exit_status(*pid).is_some(), "containers: one did not exit")?;
    }
    let used = mm::heap::used().saturating_sub(heap) as u64;
    for pid in &pids {
        if process::exit_status(*pid) != Some(LOAD_EXIT_OK) {
            return Err("containers: one exited with the wrong status");
        }
        process::destroy_process(*pid);
    }
    await_server_ready(server, "containers: the filesystem server did not carry on")?;
    Ok(used)
}

/// Give up the CPU until `done`. Bounded by a minute of ticks.
fn yield_until(done: impl Fn() -> bool, what: &'static str) -> Result<(), &'static str> {
    let end = crate::arch::time::tick_count() + 6_000;
    while !done() {
        if crate::arch::time::tick_count() > end {
            return Err(what);
        }
        sched::yield_now();
    }
    Ok(())
}
