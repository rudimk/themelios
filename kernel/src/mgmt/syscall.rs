//! # The management-ABI syscall dispatcher (`SYS_MGMT`), architecture-neutral
//!
//! One function, called by both architectures' native syscall dispatchers, servicing the
//! op-multiplexed container management ABI that the ring-3 `api-server` drives.
//!
//! ## Why it moved here in Phase 8.10
//!
//! It lived in `arch::x86_64::syscall` and read its arguments as `frame.rdi`, `frame.rsi`,
//! `frame.rdx`, `frame.r10`, `frame.r8` and `frame.r9`. That is the third time this exact
//! move has been made — `fs::syscall` in 8.6 and `net::syscall` in 8.7 — and for the third
//! time the reason is that two dispatchers for one ABI can drift while both compile. Here
//! it reads the frame's **positional** accessors, so there is one implementation and
//! nothing to keep in step.
//!
//! ## The register crossing, which is the one thing to get right
//!
//! Slots 0-3 are the same registers under both ABIs this kernel serves. **Slots 4 and 5
//! are not**: native slot 4 is `r9` and native slot 5 is `r8` on x86_64, crossed against
//! the Linux mapping that [`SyscallFrame::arg4`]/[`arg5`](SyscallFrame::arg5) implement.
//! `libthemelios`' three mgmt wrappers all pass
//!
//! ```text
//! [op, mgmt_cap, in_ptr, in_len, out_len, out_ptr]
//! ```
//!
//! so **the output capacity is slot 4 and the output pointer is slot 5**, and this module
//! reads them through [`arg_native4`](SyscallFrame::arg_native4) and
//! [`arg_native5`](SyscallFrame::arg_native5). `arg_native5` was added for this module and
//! deliberately not before: its own docs record that an accessor nothing distinguishes from
//! `arg5` is worse than no accessor, and until `SYS_MGMT` reached aarch64 nothing could
//! tell them apart.
//!
//! Confusing the two would hand `emit` the *capacity* as an address and write a JSON
//! document there — a wild kernel write into ring 3, on amd64 only, since on aarch64 both
//! ABIs use `x0`-`x5`. That is 8.7's `SYS_SENDTO`-to-port-0 bug one register over, and
//! `test_api_server` is what catches it: every read verb returns its byte count through
//! that pointer.
//!
//! ## What is *not* here
//!
//! No capability check and no audit call. Every verb is capability-checked against the
//! caller's `Management` cap and audited inside [`crate::mgmt`] itself, which is where it
//! belongs: this module is a register-to-argument shim, and a second enforcement point
//! would be a second thing to forget.

use crate::arch::syscall::{
    abi::{
        MGMT_LOGS_MAX, MGMT_OP_AUDIT_DENY, MGMT_OP_CREATE, MGMT_OP_INSPECT, MGMT_OP_LIST,
        MGMT_OP_LISTEN, MGMT_OP_LOGS, MGMT_OP_NODE_INFO, MGMT_OP_START, MGMT_OP_STOP,
    },
    copy_from_user, copy_to_user, SyscallFrame,
};
use crate::cap::CapHandle;
use crate::mgmt::MgmtError;

extern crate alloc;

/// Copy a read verb's JSON result into the caller's output buffer (slot 5 = ptr,
/// slot 4 = capacity), returning the byte count or a high-bit `MgmtError`.
///
/// The length is checked against the capacity **before** `copy_to_user`, so an over-length
/// response fails closed as `BufferTooSmall` and never truncates.
fn emit(frame: &mut SyscallFrame, result: Result<alloc::vec::Vec<u8>, MgmtError>) {
    let ret = match result {
        Ok(json) => {
            let out_ptr = frame.arg_native5();
            let out_cap = frame.arg_native4() as usize;
            if json.len() > out_cap {
                MgmtError::BufferTooSmall.as_syscall_ret()
            } else if copy_to_user(out_ptr, &json) {
                json.len() as u64
            } else {
                MgmtError::InvalidArgument.as_syscall_ret()
            }
        }
        Err(e) => e.as_syscall_ret(),
    };
    frame.set_ret(ret);
}

/// Dispatch one `SYS_MGMT` call. Slot 0 selects the verb.
pub fn dispatch(frame: &mut SyscallFrame) {
    let pid = crate::sched::current_process_id();
    let bad_op = MgmtError::InvalidArgument.as_syscall_ret();
    let mgmt_handle = CapHandle::from_raw(frame.arg1() as u32);

    match frame.arg0() {
        MGMT_OP_LISTEN => {
            // Slot 1 = Management cap handle, slot 2 = TCP port.
            let port = frame.arg2() as u16;
            let ret = match crate::mgmt::listen(pid, mgmt_handle, port) {
                // Success: the freshly minted listener Socket cap handle (bit 63
                // clear). The caller accepts on it via SYS_ACCEPT.
                Ok(listener) => listener as u64,
                Err(e) => e.as_syscall_ret(),
            };
            frame.set_ret(ret);
        }
        MGMT_OP_LIST => {
            // No input; JSON array of container summaries into slot5[..slot4].
            emit(frame, crate::mgmt::list(pid, mgmt_handle));
        }
        MGMT_OP_NODE_INFO => {
            // No input; node-info JSON object into slot5[..slot4].
            emit(frame, crate::mgmt::node_info(pid, mgmt_handle));
        }
        MGMT_OP_INSPECT => {
            // Slot 2 = id/name ptr, slot 3 = id/name len; JSON detail object out.
            let id = match copy_from_user(frame.arg2(), frame.arg3() as usize) {
                Some(bytes) => bytes,
                None => {
                    frame.set_ret(bad_op);
                    return;
                }
            };
            match core::str::from_utf8(&id) {
                Ok(id) => emit(frame, crate::mgmt::inspect(pid, mgmt_handle, id)),
                Err(_) => frame.set_ret(bad_op),
            }
        }
        MGMT_OP_CREATE => {
            // Slots 2/3 = "image\0name" (NUL-separated). Splits on the first NUL; no NUL
            // → empty name (auto-generated); leading NUL → empty image → the mgmt
            // layer rejects it (InvalidArgument). Output: {"Id":…} JSON.
            let input = match copy_from_user(frame.arg2(), frame.arg3() as usize) {
                Some(bytes) => bytes,
                None => {
                    frame.set_ret(bad_op);
                    return;
                }
            };
            let (image_b, name_b) = match input.iter().position(|&b| b == 0) {
                Some(nul) => (&input[..nul], &input[nul + 1..]),
                None => (&input[..], &input[..0]),
            };
            match (core::str::from_utf8(image_b), core::str::from_utf8(name_b)) {
                (Ok(image), Ok(name)) => {
                    emit(frame, crate::mgmt::create(pid, mgmt_handle, image, name))
                }
                _ => frame.set_ret(bad_op),
            }
        }
        MGMT_OP_START | MGMT_OP_STOP => {
            // Slots 2/3 = id/name. Success writes 0 bytes (Docker 204).
            let id = match copy_from_user(frame.arg2(), frame.arg3() as usize) {
                Some(bytes) => bytes,
                None => {
                    frame.set_ret(bad_op);
                    return;
                }
            };
            match core::str::from_utf8(&id) {
                Ok(id) if frame.arg0() == MGMT_OP_START => {
                    emit(frame, crate::mgmt::start(pid, mgmt_handle, id))
                }
                Ok(id) => emit(frame, crate::mgmt::stop(pid, mgmt_handle, id)),
                Err(_) => frame.set_ret(bad_op),
            }
        }
        MGMT_OP_LOGS => {
            // Slots 2/3 = id/name; raw log bytes out. The tail is capped at
            // min(out_capacity, MGMT_LOGS_MAX) so the result always fits the buffer
            // (BufferTooSmall is structurally impossible) and the copy is bounded.
            let id = match copy_from_user(frame.arg2(), frame.arg3() as usize) {
                Some(bytes) => bytes,
                None => {
                    frame.set_ret(bad_op);
                    return;
                }
            };
            let tail = (frame.arg_native4() as usize).min(MGMT_LOGS_MAX);
            match core::str::from_utf8(&id) {
                Ok(id) => emit(frame, crate::mgmt::logs(pid, mgmt_handle, id, Some(tail))),
                Err(_) => frame.set_ret(bad_op),
            }
        }
        MGMT_OP_AUDIT_DENY => {
            // No input; records an auth-rejection audit entry. Success writes 0.
            let ret = match crate::mgmt::audit_deny(pid, mgmt_handle) {
                Ok(()) => 0,
                Err(e) => e.as_syscall_ret(),
            };
            frame.set_ret(ret);
        }
        _ => frame.set_ret(bad_op),
    }
}
