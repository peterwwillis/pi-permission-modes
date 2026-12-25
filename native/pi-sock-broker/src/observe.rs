//! Write-intent observation: the syscall table, JSON events, and the stock
//! outer-stub loop kept for the no-broker path.

use crate::sys::{self, arch, SeccompNotif};
use std::ffi::CString;

pub struct ObserveCall {
    pub nr: i32,
    pub name: &'static str,
    pub path_arg: i8,
    pub path2_arg: i8,
    pub flags_arg: i8,
    pub dirfd_arg: i8,
    pub dirfd2_arg: i8,
}

#[cfg(target_arch = "x86_64")]
static CALLS: &[ObserveCall] = &[
    ObserveCall { nr: arch::OPENAT, name: "openat", path_arg: 1, path2_arg: -1, flags_arg: 2, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::OPENAT2, name: "openat2", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::UNLINKAT, name: "unlinkat", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::MKDIRAT, name: "mkdirat", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::MKNODAT, name: "mknodat", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::SYMLINKAT, name: "symlinkat", path_arg: 2, path2_arg: -1, flags_arg: -1, dirfd_arg: 1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::LINKAT, name: "linkat", path_arg: 1, path2_arg: 3, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: 2 },
    ObserveCall { nr: arch::RENAMEAT, name: "renameat", path_arg: 1, path2_arg: 3, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: 2 },
    ObserveCall { nr: arch::RENAMEAT2, name: "renameat2", path_arg: 1, path2_arg: 3, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: 2 },
    ObserveCall { nr: arch::FCHMODAT, name: "fchmodat", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::FCHMODAT2, name: "fchmodat2", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::FCHOWNAT, name: "fchownat", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::UTIMENSAT, name: "utimensat", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::OPEN, name: "open", path_arg: 0, path2_arg: -1, flags_arg: 1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::CREAT, name: "creat", path_arg: 0, path2_arg: -1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::UNLINK, name: "unlink", path_arg: 0, path2_arg: -1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::RMDIR, name: "rmdir", path_arg: 0, path2_arg: -1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::RENAME, name: "rename", path_arg: 0, path2_arg: 1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::LINK, name: "link", path_arg: 0, path2_arg: 1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::SYMLINK, name: "symlink", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::MKDIR, name: "mkdir", path_arg: 0, path2_arg: -1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::MKNOD, name: "mknod", path_arg: 0, path2_arg: -1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::TRUNCATE, name: "truncate", path_arg: 0, path2_arg: -1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::CHMOD, name: "chmod", path_arg: 0, path2_arg: -1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::CHOWN, name: "chown", path_arg: 0, path2_arg: -1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::LCHOWN, name: "lchown", path_arg: 0, path2_arg: -1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::UTIME, name: "utime", path_arg: 0, path2_arg: -1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::UTIMES, name: "utimes", path_arg: 0, path2_arg: -1, flags_arg: -1, dirfd_arg: -1, dirfd2_arg: -1 },
];

#[cfg(target_arch = "aarch64")]
static CALLS: &[ObserveCall] = &[
    ObserveCall { nr: arch::OPENAT, name: "openat", path_arg: 1, path2_arg: -1, flags_arg: 2, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::OPENAT2, name: "openat2", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::UNLINKAT, name: "unlinkat", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::MKDIRAT, name: "mkdirat", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::MKNODAT, name: "mknodat", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::SYMLINKAT, name: "symlinkat", path_arg: 2, path2_arg: -1, flags_arg: -1, dirfd_arg: 1, dirfd2_arg: -1 },
    ObserveCall { nr: arch::LINKAT, name: "linkat", path_arg: 1, path2_arg: 3, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: 2 },
    ObserveCall { nr: arch::RENAMEAT, name: "renameat", path_arg: 1, path2_arg: 3, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: 2 },
    ObserveCall { nr: arch::RENAMEAT2, name: "renameat2", path_arg: 1, path2_arg: 3, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: 2 },
    ObserveCall { nr: arch::FCHMODAT, name: "fchmodat", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::FCHMODAT2, name: "fchmodat2", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::FCHOWNAT, name: "fchownat", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
    ObserveCall { nr: arch::UTIMENSAT, name: "utimensat", path_arg: 1, path2_arg: -1, flags_arg: -1, dirfd_arg: 0, dirfd2_arg: -1 },
];

pub fn calls() -> &'static [ObserveCall] {
    CALLS
}

pub fn find_call(nr: i32) -> Option<&'static ObserveCall> {
    CALLS.iter().find(|c| c.nr == nr)
}

pub fn json_escape(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    for &c in src {
        match c {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x00..=0x1f => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend_from_slice(b"\\u00");
                out.push(HEX[(c >> 4) as usize]);
                out.push(HEX[(c & 0xf) as usize]);
            }
            _ => out.push(c),
        }
    }
    out
}

pub fn read_remote_bytes(pid: i32, addr: u64, cap: usize) -> Option<Vec<u8>> {
    if addr == 0 || cap == 0 {
        return None;
    }
    let mut buf = vec![0u8; cap];
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: cap,
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: cap,
    };
    let mut n = unsafe {
        libc::process_vm_readv(
            pid,
            &local,
            1,
            &remote,
            1,
            0,
        )
    };
    if n < 0 && sys::errno() == libc::EFAULT {
        let first = (4096 - (addr & 4095)) as usize;
        let retry = first.min(cap);
        if retry > 0 {
            let local2 = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: retry,
            };
            let remote2 = libc::iovec {
                iov_base: addr as *mut libc::c_void,
                iov_len: retry,
            };
            n = unsafe { libc::process_vm_readv(pid, &local2, 1, &remote2, 1, 0) };
        }
    }
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(buf)
}

pub fn read_remote_cstr(pid: i32, addr: u64, cap: usize) -> Option<Vec<u8>> {
    let mut buf = read_remote_bytes(pid, addr, cap)?;
    if let Some(pos) = buf.iter().position(|&b| b == 0) {
        buf.truncate(pos);
    }
    Some(buf)
}

pub fn resolve_relative(
    proc_fd: i32,
    pid: i32,
    args: &[u64; 6],
    dirfd_arg: i8,
    rel: &[u8],
) -> Option<Vec<u8>> {
    if proc_fd < 0 {
        return None;
    }
    let dirfd = if dirfd_arg >= 0 {
        (args[dirfd_arg as usize] as u32) as i32
    } else {
        sys::AT_FDCWD
    };
    let link = if dirfd == sys::AT_FDCWD {
        format!("{pid}/cwd")
    } else if dirfd < 0 {
        return None;
    } else {
        format!("{pid}/fd/{dirfd}")
    };
    let c_link = CString::new(link).ok()?;
    let mut buf = [0u8; 4096];
    let n = unsafe {
        libc::readlinkat(
            proc_fd,
            c_link.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
        )
    };
    if n <= 0 || buf[0] != b'/' {
        return None;
    }
    let mut out = Vec::with_capacity(n as usize + 1 + rel.len());
    out.extend_from_slice(&buf[..n as usize]);
    out.push(b'/');
    out.extend_from_slice(rel);
    Some(out)
}

pub fn connect_observe_sock(path: &str) -> Option<i32> {
    if path.is_empty() {
        return None;
    }
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    sys::connect_unix_path(path.as_bytes(), libc::SOCK_STREAM, true).ok()
}

pub fn emit_header(out_fd: i32, encoded: &str) {
    if out_fd < 0 || encoded.is_empty() {
        return;
    }
    let mut line = Vec::new();
    line.extend_from_slice(b"{\"encodedCommand\":\"");
    line.extend_from_slice(encoded.as_bytes());
    line.extend_from_slice(b"\"}\n");
    let _ = sys::send_bytes(out_fd, &line, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL);
}

pub fn emit_event(
    out_fd: i32,
    call: Option<&ObserveCall>,
    nr: i32,
    pid: i32,
    path: &[u8],
    encoded: Option<&str>,
) {
    if out_fd < 0 {
        return;
    }
    let name = call.map(|c| c.name).unwrap_or("syscall");
    let esc = json_escape(path);
    let mut line = Vec::new();
    line.extend_from_slice(
        format!("{{\"nr\":{nr},\"syscall\":\"{name}\",\"pid\":{pid},\"path\":\"").as_bytes(),
    );
    line.extend_from_slice(&esc);
    line.push(b'"');
    if let Some(enc) = encoded {
        if !enc.is_empty() {
            line.extend_from_slice(b",\"encodedCommand\":\"");
            line.extend_from_slice(enc.as_bytes());
            line.push(b'"');
        }
    }
    line.extend_from_slice(b"}\n");
    let _ = sys::send_bytes(out_fd, &line, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL);
}

/// Handle one write-observer notification: capture paths while frozen,
/// CONTINUE (this is diagnostics only, never policy), then emit events.
pub fn handle_observe(
    notify_fd: i32,
    req: &SeccompNotif,
    out_fd: i32,
    encoded: Option<&str>,
    proc_fd: i32,
) {
    let oc = find_call(req.data.nr);
    let mut paths: Vec<Vec<u8>> = Vec::new();
    if let Some(c) = oc {
        if out_fd >= 0 && sys::notif_id_valid(notify_fd, req.id) {
            let idxs = [c.path_arg, c.path2_arg];
            let dirfds = [c.dirfd_arg, c.dirfd2_arg];
            for k in 0..2 {
                let idx = idxs[k];
                if idx < 0 {
                    continue;
                }
                let addr = req.data.args[idx as usize];
                let Some(buf) = read_remote_cstr(req.pid as i32, addr, 4096) else {
                    continue;
                };
                if buf.is_empty() {
                    continue;
                }
                if buf[0] == b'/' {
                    paths.push(buf);
                } else if let Some(p) =
                    resolve_relative(proc_fd, req.pid as i32, &req.data.args, dirfds[k], &buf)
                {
                    paths.push(p);
                }
            }
        }
    }
    let _ = sys::notif_send(
        notify_fd,
        req.id,
        0,
        0,
        sys::SECCOMP_USER_NOTIF_FLAG_CONTINUE,
    );
    let Some(c) = oc else {
        return;
    };
    for p in paths {
        emit_event(out_fd, Some(c), req.data.nr, req.pid as i32, &p, encoded);
    }
}

fn wait_child_exited_nowait(child: i32) -> bool {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let r = unsafe {
        libc::waitid(
            libc::P_PID,
            child as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    r == 0 && unsafe { info.si_pid() } == child
}

/// Stock path supervisor: runs in the outer stub inside bwrap, answers every
/// write notification with CONTINUE and emits JSON events.
pub fn supervise_stock(
    child: i32,
    notify_fd: i32,
    out_fd: i32,
    encoded: Option<&str>,
    proc_fd: i32,
) {
    let pidfd = sys::pidfd_open(child, 0).unwrap_or(-1);
    loop {
        let mut fds = [
            libc::pollfd {
                fd: notify_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: pidfd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds = if pidfd >= 0 { 2 } else { 1 };
        let tmo = if pidfd >= 0 { -1 } else { 200 };
        let pr = unsafe { libc::poll(fds.as_mut_ptr(), nfds, tmo) };
        if pr < 0 {
            if sys::errno() == libc::EINTR {
                continue;
            }
            break;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            let mut req = SeccompNotif::default();
            match sys::notif_recv(notify_fd, &mut req) {
                Ok(()) => handle_observe(notify_fd, &req, out_fd, encoded, proc_fd),
                Err(e) => {
                    let code = e.raw_os_error().unwrap_or(0);
                    if code != libc::EINTR && code != libc::ENOENT {
                        break;
                    }
                }
            }
        }
        if fds[0].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            break;
        }
        if pidfd >= 0 {
            if fds[1].revents != 0 {
                break;
            }
        } else if wait_child_exited_nowait(child) {
            break;
        }
    }
    if pidfd >= 0 {
        sys::close_fd(pidfd);
    }
}
