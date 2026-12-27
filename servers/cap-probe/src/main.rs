//! # Capability probe (Phase 9.5)
//!
//! A ring-3 program that makes one capability-checked syscall per request and replies with
//! exactly what the kernel returned. The kernel's `test_cap_violations` decides which
//! capability each handle names and what the answer should have been. Keeping the policy
//! there means that this program cannot pass by agreeing with itself.
//!
//! A request is `[syscall number, SYS_MGMT verb, capability handle, 0]` and the reply is
//! `[result, 0, 0, 0]`. The numbers come from the kernel's own ABI file, through
//! `libthemelios`.
//!
//! Every other argument is valid, and buffers are real. A denial therefore has to come from
//! the capability check, and cannot be a bad-pointer error that happens to look like one.

#![no_std]
#![no_main]

use libthemelios::{abi, boot_info, ipc, syscall};

/// The reply for a request that names no syscall this program knows. No kernel error has
/// this value, so the test cannot mistake it for a denial.
const UNKNOWN_REQUEST: u64 = u64::MAX;

#[no_mangle]
pub extern "C" fn server_main() -> ! {
    let info = boot_info();
    loop {
        let req = ipc::receive(info.fs_endpoint);
        let ret = attempt(req.words[0], req.words[1], req.words[2]);
        ipc::reply(info.fs_endpoint, req.reply_token, [ret, 0, 0, 0]);
    }
}

/// Make syscall `nr` (verb `op`, for `SYS_MGMT`) with capability handle `cap`.
fn attempt(nr: u64, op: u64, cap: u64) -> u64 {
    // A name no container has, and a path that is well formed.
    let name = b"/none";
    let (ptr, len) = (name.as_ptr(), name.len());
    let mut buf = [0u8; 256];
    let out = buf.as_mut_ptr();
    match nr {
        abi::SYS_OPEN => syscall::open(cap, ptr, len, 0),
        abi::SYS_STAT => syscall::stat(cap, ptr, len, out),
        abi::SYS_READ_FILE => syscall::read_file(cap, out, 16, 0),
        abi::SYS_WRITE_FILE => syscall::write_file(cap, ptr, len, 0),
        abi::SYS_CLOSE => syscall::close(cap),
        abi::SYS_READDIR => syscall::readdir(cap, out, 1, 256),
        // The socket type is one that does not exist. With the right capability this is
        // refused as a bad argument, *after* the capability check has passed.
        abi::SYS_SOCKET => syscall::socket(u64::MAX, cap),
        abi::SYS_BIND => syscall::bind(cap, 0, 9),
        abi::SYS_SENDTO => syscall::sendto(cap, ptr, len, 0, 9),
        abi::SYS_RECVFROM => syscall::recvfrom(cap, out, 16, unsafe { out.add(64) }),
        abi::SYS_SOCKET_CLOSE => syscall::socket_close(cap),
        abi::SYS_CONNECT => syscall::connect(cap, 0, 9),
        abi::SYS_LISTEN => syscall::listen(cap, 1),
        abi::SYS_ACCEPT => syscall::accept(cap, out),
        abi::SYS_TCP_SEND => syscall::tcp_send(cap, ptr, len),
        abi::SYS_TCP_RECV => syscall::tcp_recv(cap, out, 16),
        abi::SYS_MGMT => match op {
            abi::MGMT_OP_LISTEN => syscall::mgmt_listen(cap, 9),
            abi::MGMT_OP_LIST => syscall::mgmt_list(cap, out, 256),
            abi::MGMT_OP_INSPECT => syscall::mgmt_inspect(cap, ptr, len as u64, out, 256),
            abi::MGMT_OP_NODE_INFO => syscall::mgmt_node_info(cap, out, 256),
            abi::MGMT_OP_CREATE => syscall::mgmt_create(cap, ptr, len as u64, out, 256),
            abi::MGMT_OP_START => syscall::mgmt_start(cap, ptr, len as u64),
            abi::MGMT_OP_STOP => syscall::mgmt_stop(cap, ptr, len as u64),
            abi::MGMT_OP_LOGS => syscall::mgmt_logs(cap, ptr, len as u64, out, 256),
            abi::MGMT_OP_AUDIT_DENY => syscall::mgmt_audit_deny(cap),
            _ => UNKNOWN_REQUEST,
        },
        _ => UNKNOWN_REQUEST,
    }
}
