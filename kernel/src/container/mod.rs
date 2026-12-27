//! # Container runtime (Phase 5.5)
//!
//! The payoff of Phases 5.0–5.4: take an OCI/docker-save image, assemble its
//! rootfs on a writable mount, and launch its entrypoint as a **capability-
//! isolated Linux process** whose only filesystem authority is that rootfs.
//!
//! ```text
//!   image bundle ──oci::unpack──▶ files+config
//!                     │
//!                     ├─ write files to a rootfs mount (kmkdir/kcreate/kwrite)
//!                     └─ load /entrypoint ELF *from the rootfs* (VfsByteSource)
//!                            │
//!                            ▼
//!             a Linux process: rootfs_mount = the assembled rootfs,
//!             argv = entrypoint++cmd, env, cwd — run in ring 3
//! ```
//!
//! Isolation is structural (the thesis): the container process holds only its
//! rootfs; Linux path syscalls resolve against that one mount and cannot escape
//! (Phase 5.2). Its exit status is captured (Phase 5.5) so a waiter can report it.
//!
//! **Containment note:** `oci::unpack` parses untrusted image bytes and currently
//! runs in the kernel. It is safe `alloc`-only Rust that returns `Result` (no
//! `unsafe`, no panic on bad input), so a bug is a contained error, not memory
//! corruption. Relocating the parser into a dedicated ring-3 `oci-server` is a
//! documented hardening step (the parser lifts unchanged) — it does not change
//! this runtime's shape.

use crate::fs;
use crate::linux::elf::{self, ByteSource, ElfError};
use crate::oci;
use crate::process::{self, Personality, ProcessId};
use alloc::string::String;
use alloc::vec::Vec;

extern crate alloc;

/// Container metadata registry (Phase 6.1): id/name/image/created/command/state
/// keyed to the backing pid, surviving the process for `docker ps`/`inspect`.
pub mod registry;

/// Errors from launching a container.
#[derive(Debug)]
pub enum RunError {
    /// The image bundle could not be unpacked.
    Unpack(oci::OciError),
    /// Writing the rootfs to the mount failed.
    Rootfs,
    /// The image has no entrypoint (empty Entrypoint and Cmd).
    NoEntrypoint,
    /// The entrypoint ELF could not be loaded from the rootfs.
    Load(ElfError),
}

/// An [`elf::ByteSource`] that reads an ELF from a file on a VFS mount, so the
/// loader can load a container's entrypoint straight out of its rootfs.
pub struct VfsByteSource {
    mount: u64,
    fd: u64,
    size: usize,
}

impl VfsByteSource {
    /// Open `path` on `mount` for reading. Fails if it isn't a regular file.
    pub fn open(mount: u64, path: &[u8]) -> Result<Self, ()> {
        let (size, is_dir) = fs::kstat(mount, path).map_err(|_| ())?;
        if is_dir {
            return Err(());
        }
        let fd = fs::kopen(mount, path).map_err(|_| ())?;
        Ok(Self { mount, fd, size: size as usize })
    }
    /// Close the underlying VFS fd (call once loading is done).
    pub fn close(&self) {
        let _ = fs::kclose(self.mount, self.fd);
    }
}

impl ByteSource for VfsByteSource {
    fn len(&self) -> usize {
        self.size
    }
    fn read_at(&self, off: usize, buf: &mut [u8]) -> Result<(), ElfError> {
        // `off` can come straight from the image, so a read past the end is refused here
        // rather than passed on to the filesystem server.
        match off.checked_add(buf.len()) {
            Some(end) if end <= self.size => {}
            _ => return Err(ElfError::TooSmall),
        }
        // The VFS may return short reads; loop until `buf` is filled.
        let mut done = 0usize;
        while done < buf.len() {
            match fs::kread(self.mount, self.fd, (off + done) as u64, &mut buf[done..]) {
                Ok(0) => return Err(ElfError::TooSmall), // EOF before the range end
                Ok(n) => done += n,
                Err(_) => return Err(ElfError::TooSmall),
            }
        }
        Ok(())
    }
}

/// Map an **image-declared** path to the host path it is written to on `mount`,
/// applied at assembly time.
///
/// SECURITY (Phase 6.1b, Momus): image paths are **untrusted** — a malicious layer
/// member named `../../host_secret` would, written verbatim under a container
/// base, be resolved by the ext2 server's `..`-honoring path walk and escape the
/// base (clobbering the mount root or a sibling container). So every image path is
/// first run through the same audited `..`-clamp the runtime uses
/// (`linux::fs::resolve_path`, which collapses `..` at the root), then prefixed
/// with the container base. Assembly and runtime therefore agree on where a file
/// lives, and neither can be made to escape.
fn assembly_host_path(base: Option<&str>, image_path: &str) -> String {
    let rel = crate::linux::fs::resolve_path("/", image_path); // clamps `..` at root
    match base {
        Some(b) if rel != "/" => {
            let mut s = String::from(b);
            s.push_str(&rel);
            s
        }
        Some(b) => String::from(b),
        None => rel,
    }
}

/// Create every ancestor directory of `host_path` on `mount` (best-effort;
/// existing dirs are fine). `host_path` is the already-clamped, base-prefixed host
/// path (so this also creates the container base dir, e.g. `/c/<id>`, as a side
/// effect of the first file written under it).
fn ensure_parent_dirs(mount: u64, host_path: &str) {
    let mut acc = String::new();
    // Split on '/', creating each prefix directory except the final component.
    let comps: Vec<&str> = host_path.trim_start_matches('/').split('/').collect();
    for comp in &comps[..comps.len().saturating_sub(1)] {
        if comp.is_empty() {
            continue;
        }
        acc.push('/');
        acc.push_str(comp);
        let _ = fs::kmkdir(mount, acc.as_bytes()); // ignore AlreadyExists
    }
}

/// Write an unpacked image's files onto `mount` under the container `base`
/// (`None` = the mount root), creating parent directories. Every image path is
/// `..`-clamped + base-prefixed by [`assembly_host_path`] before it touches the
/// server (see its SECURITY note).
fn assemble_rootfs(mount: u64, base: Option<&str>, image: &oci::Image) -> Result<(), RunError> {
    for f in &image.files {
        let host = assembly_host_path(base, &f.path);
        if f.is_dir {
            ensure_parent_dirs(mount, &host);
            let _ = fs::kmkdir(mount, host.as_bytes());
            continue;
        }
        ensure_parent_dirs(mount, &host);
        let fd = match fs::kcreate(mount, host.as_bytes()) {
            Ok(fd) => fd,
            // If it already exists, open it and overwrite from the start.
            Err(_) => fs::kopen(mount, host.as_bytes()).map_err(|_| RunError::Rootfs)?,
        };
        if !f.data.is_empty() {
            fs::kwrite(mount, fd, 0, &f.data).map_err(|_| RunError::Rootfs)?;
        }
        let _ = fs::kclose(mount, fd);
    }
    Ok(())
}

/// Unpack `bundle`, assemble its rootfs on `mount`, and create (but do **not**
/// yet start) the container process: a Linux process rooted at `mount`, with argv
/// = entrypoint++cmd, the image env, and cwd. Returns the new pid so the caller
/// can do any final setup (e.g. mapping a region) before [`start`].
pub fn create(bundle: &[u8], mount: u64) -> Result<ProcessId, RunError> {
    create_confined(bundle, mount, None).map(|(pid, _)| pid)
}

/// Like [`create`], but also returns the resolved argv (entrypoint++cmd) so the
/// caller can record the container's command in its metadata (Phase 6.1). Rooted
/// at the mount root (no confinement).
pub fn create_with_argv(bundle: &[u8], mount: u64) -> Result<(ProcessId, Vec<String>), RunError> {
    create_confined(bundle, mount, None)
}

/// Create a container, optionally **confined** to a `base` subdirectory of `mount`
/// (Phase 6.1b). `Some("/c/<id>")` assembles the image under that subdir, loads
/// the entrypoint from there, and marks the process confined so all its path
/// syscalls are clamped to the subtree; `None` roots it at the mount root.
///
/// **Fail-closed (Momus M1):** the process's `rootfs_mount` **and** `rootfs_base`
/// are set together, before any fallible assembly step, so the process is never
/// mount-rooted.
///
/// **On failure the process is destroyed.** The caller gets no pid back, so nobody else could
/// do it, and a node offered one bad image after another would run out of memory. The files
/// already written under `base` do stay on the mount.
pub fn create_confined(
    bundle: &[u8],
    mount: u64,
    base: Option<&str>,
) -> Result<(ProcessId, Vec<String>), RunError> {
    let image = oci::unpack(bundle).map_err(RunError::Unpack)?;

    let (pid, _) = process::create_process("container", None);
    // Set mount AND base together, up front, so the process is never mount-rooted
    // while confined files are being staged (fail-closed).
    process::set_rootfs_mount(pid, mount);
    if let Some(b) = base {
        process::set_rootfs_base(pid, String::from(b));
    }

    match prepare(pid, &image, mount, base) {
        Ok(argv) => Ok((pid, argv)),
        Err(e) => {
            process::destroy_process(pid);
            Err(e)
        }
    }
}

/// The part of [`create_confined`] that can fail once the process exists: write the rootfs,
/// load the entrypoint and build its stack. Returns the resolved argv.
fn prepare(
    pid: ProcessId,
    image: &oci::Image,
    mount: u64,
    base: Option<&str>,
) -> Result<Vec<String>, RunError> {
    assemble_rootfs(mount, base, image)?;

    // Entrypoint binary path + argv (entrypoint then cmd); fall back to cmd alone.
    let mut argv: Vec<String> = Vec::new();
    argv.extend(image.config.entrypoint.iter().cloned());
    argv.extend(image.config.cmd.iter().cloned());
    let entry_path = argv.first().cloned().ok_or(RunError::NoEntrypoint)?;

    // Load the entrypoint ELF from where assembly wrote it (clamped + base-prefixed
    // by the same mapping, so a `..` in the image's Entrypoint can't read out).
    let host_entry = assembly_host_path(base, &entry_path);
    let src = VfsByteSource::open(mount, host_entry.as_bytes()).map_err(|_| RunError::Rootfs)?;
    let load = elf::load_into(pid, &src);
    src.close();
    let img = load.map_err(RunError::Load)?;

    // Build argv/env as &str slices for the initial stack.
    let argv_refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let env_refs: Vec<&str> = image.config.env.iter().map(|s| s.as_str()).collect();
    let rsp =
        elf::build_initial_stack(pid, &img, &argv_refs, &env_refs).map_err(RunError::Load)?;

    process::set_user_entry(pid, img.entry, rsp);
    process::set_personality(pid, Personality::Linux);
    process::set_cwd(pid, image.config.cwd.clone());
    Ok(argv)
}

/// Start a container process created by [`create`] (spawns its ring-3 task).
pub fn start(pid: ProcessId) {
    crate::linux::spawn_loaded("container", pid);
    #[cfg(feature = "test")]
    if LET_EXIT_BEFORE_START_RETURNS.load(core::sync::atomic::Ordering::SeqCst) {
        // Bounded, so a container that never exits fails its test instead of hanging here.
        for _ in 0..100_000 {
            if process::exit_status(pid).is_some() {
                break;
            }
            crate::sched::yield_now();
        }
    }
}

/// Test-only: make [`start`] give up the CPU until the new container has exited.
///
/// This is what a timer tick landing straight after the spawn does to a container that
/// exits quickly. The window is far too short to hit on purpose, so the test for it sets
/// this instead (`test_start_keeps_an_early_exit`).
#[cfg(feature = "test")]
pub static LET_EXIT_BEFORE_START_RETURNS: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Force-terminate a running container (Phase 5.7): the minimal `SIGKILL`
/// equivalent. Tears the process down — killing its tasks and freeing its
/// address space — via [`process::destroy_process`].
///
/// **Safety guard**: only a *container* is a valid target. We refuse anything
/// that isn't a Linux process rooted at a rootfs mount (`personality == Linux &&
/// rootfs_mount.is_some()`, both set by [`create`]). This stops a stray
/// `stop <pid>` from destroying a kernel service (the block/ext2/net servers),
/// which `destroy_process` itself would otherwise permit for any non-PID-0
/// process. Returns `false` if `pid` is not a live container.
pub fn terminate(pid: ProcessId) -> bool {
    let is_container = matches!(process::personality(pid), Personality::Linux)
        && process::rootfs_mount(pid).is_some();
    if !is_container {
        return false;
    }
    // Reflect the force-kill in the metadata registry (128 + SIGKILL(9)), so
    // `ps` shows the container as exited rather than still running.
    registry::note_exit(pid, 137);
    process::destroy_process(pid)
}

// --- Demo image (for the `run` shell command) ---

/// Build one 512-byte USTAR header (see `oci::tar` for the reader side).
fn tar_header(name: &str, size: usize, typeflag: u8) -> [u8; 512] {
    let mut h = [0u8; 512];
    let nb = name.as_bytes();
    let n = nb.len().min(100);
    h[..n].copy_from_slice(&nb[..n]);
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    let s = alloc::format!("{:011o}\0", size);
    h[124..136].copy_from_slice(s.as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[156] = typeflag;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    let cs = alloc::format!("{:06o}\0 ", sum);
    h[148..156].copy_from_slice(cs.as_bytes());
    h
}

/// Assemble a tar archive from `(name, data, typeflag)` entries.
fn make_tar(entries: &[(&str, &[u8], u8)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data, tf) in entries {
        out.extend_from_slice(&tar_header(name, data.len(), *tf));
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.extend(core::iter::repeat(0u8).take(pad));
    }
    out.extend(core::iter::repeat(0u8).take(1024));
    out
}

/// Build a self-contained demo image: a single-layer docker-save bundle whose
/// entrypoint `/init` is the embedded `linux-smoke` binary. Used by the `run`
/// shell command to demonstrate the container runtime without a staged image
/// (real-image staging arrives with the registry in 5.6).
pub fn demo_bundle() -> Vec<u8> {
    let init = crate::process::embedded::LINUX_SMOKE;
    let layer = make_tar(&[("init", init, b'0')]);
    let config = br#"{"config":{"Entrypoint":["/init"],"Env":["PATH=/bin"],"WorkingDir":"/"}}"#;
    let manifest = br#"[{"Config":"config.json","Layers":["layer.tar"]}]"#;
    make_tar(&[
        ("manifest.json", manifest, b'0'),
        ("config.json", config, b'0'),
        ("layer.tar", &layer, b'0'),
    ])
}
