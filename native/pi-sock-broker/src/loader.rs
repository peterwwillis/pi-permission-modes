//! The in-sandbox loader: a drop-in for the runtime's apply-seccomp.

use crate::bpf;
use crate::observe;
use crate::sys::{self, arch};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicI32, Ordering};

static FORWARD_TARGET: AtomicI32 = AtomicI32::new(-1);

extern "C" fn forward_signal(sig: libc::c_int) {
    let t = FORWARD_TARGET.load(Ordering::SeqCst);
    if t > 0 {
        unsafe {
            libc::kill(t, sig);
        }
    }
}

fn install_forwarders(target: i32) {
    FORWARD_TARGET.store(target, Ordering::SeqCst);
    for sig in [
        libc::SIGTERM,
        libc::SIGINT,
        libc::SIGHUP,
        libc::SIGQUIT,
        libc::SIGUSR1,
        libc::SIGUSR2,
    ] {
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = forward_signal as *const () as usize;
            sa.sa_flags = 0;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

fn reap_until(main_child: i32) -> i32 {
    loop {
        let mut status: libc::c_int = 0;
        let r = unsafe { libc::waitpid(-1, &mut status, 0) };
        if r < 0 {
            if sys::errno() == libc::EINTR {
                continue;
            }
            return 1;
        }
        if r == main_child {
            return sys::status_exit(status);
        }
    }
}

fn exit_code(code: i32) -> ! {
    unsafe { libc::_exit(code) }
}

fn do_unshare() -> bool {
    let mut made_userns = false;
    let flags = libc::CLONE_NEWPID | libc::CLONE_NEWNS;
    if unsafe { libc::unshare(flags) } < 0 {
        if sys::errno() != libc::EPERM {
            sys::die_errno("apply-seccomp: unshare(CLONE_NEWPID|CLONE_NEWNS)");
        }
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        sys::prctl(sys::PR_SET_DUMPABLE, 1, 0, 0, 0);
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } < 0 {
            sys::die_errno("apply-seccomp: unshare(CLONE_NEWUSER)");
        }
        made_userns = true;
        if sys::write_file("/proc/self/setgroups", "deny").is_err() {
            sys::die_errno(
                "apply-seccomp: write /proc/self/setgroups (nested userns is capability-restricted; caller must provide CAP_SYS_ADMIN)",
            );
        }
        if sys::write_file("/proc/self/uid_map", &format!("{uid} {uid} 1\n")).is_err() {
            sys::die_errno("apply-seccomp: write /proc/self/uid_map");
        }
        if sys::write_file("/proc/self/gid_map", &format!("{gid} {gid} 1\n")).is_err() {
            sys::die_errno("apply-seccomp: write /proc/self/gid_map");
        }
        if unsafe { libc::unshare(flags) } < 0 {
            sys::die_errno("apply-seccomp: unshare(CLONE_NEWPID|CLONE_NEWNS) after userns");
        }
    }
    if sys::prctl(sys::PR_SET_DUMPABLE, 0, 0, 0, 0) < 0 {
        sys::die_errno("apply-seccomp: prctl(PR_SET_DUMPABLE)");
    }
    made_userns
}

fn install_static(filter: &[sys::SockFilter], what: &str) {
    if let Err(e) = sys::install_filter(filter, false) {
        sys::die(&format!("apply-seccomp: prctl(PR_SET_SECCOMP, {what}): {e}"));
    }
}

fn supports_continue() -> bool {
    let r = sys::seccomp_sys(
        sys::SECCOMP_SET_MODE_FILTER,
        sys::SECCOMP_FILTER_FLAG_TSYNC_ESRCH,
        std::ptr::null_mut(),
    );
    r == -1 && sys::errno() == libc::EFAULT
}

fn build_argv(command_argv: &[std::ffi::OsString]) -> (Vec<CString>, Vec<*const libc::c_char>) {
    let cargs: Vec<CString> = command_argv
        .iter()
        .map(|a| CString::new(a.as_bytes()).unwrap_or_else(|_| CString::new("").unwrap()))
        .collect();
    let mut ptrs: Vec<*const libc::c_char> = cargs.iter().map(|c| c.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    (cargs, ptrs)
}

pub fn run() -> ! {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if args.is_empty() {
        sys::die("Usage: apply-seccomp <command> [args...]");
    }
    let command_argv = args;

    let allow_nested_userns = sys::read_env("SRT_ALLOW_NESTED_USERNS").as_deref() == Some("1");
    let observe_sock = sys::read_env("SRT_OBSERVE_SOCK");
    let encoded_cmd = sys::read_env("SRT_ENCODED_CMD");
    let handoff_path = sys::read_env("PI_SOCK_HANDOFF");

    // Connect the handoff socket before any filter exists.
    let conn_fd: i32 = if let Some(ref hp) = handoff_path {
        match sys::connect_unix_path(hp.as_bytes(), libc::SOCK_STREAM, true) {
            Ok(fd) => fd,
            Err(e) => sys::die(&format!(
                "apply-seccomp: connect({hp}) failed: {e} (fail-closed)"
            )),
        }
    } else {
        -1
    };

    // Stock observation uses a pre-fork socketpair to the outer stub. In
    // broker mode the supervisor owns the single listenable filter instead.
    let mut sp = [-1i32; 2];
    let stock_observe = observe_sock.is_some() && handoff_path.is_none();
    if stock_observe {
        let r = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                sp.as_mut_ptr(),
            )
        };
        if r < 0 {
            sp = [-1, -1];
        }
    }
    let host_proc_fd = if stock_observe {
        sys::open_path("/proc", sys::O_PATH | libc::O_DIRECTORY).unwrap_or(-1)
    } else {
        -1
    };

    let made_userns = do_unshare();

    let child = unsafe { libc::fork() };
    if child < 0 {
        sys::die_errno("apply-seccomp: fork");
    }

    if child > 0 {
        // Outer stub.
        if sp[1] >= 0 {
            sys::close_fd(sp[1]);
        }
        if conn_fd >= 0 {
            sys::close_fd(conn_fd);
        }
        if !allow_nested_userns {
            if sys::prctl(sys::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                sys::die_errno("apply-seccomp: prctl(PR_SET_NO_NEW_PRIVS, stub)");
            }
            install_static(&bpf::namespace_filter(), "stub namespaces");
        }
        install_forwarders(child);

        if stock_observe && sp[0] >= 0 {
            let notify_fd = match sys::recv_fd(sp[0]) {
                Ok((_, fd)) if fd >= 0 => fd,
                _ => -1,
            };
            sys::close_fd(sp[0]);
            if notify_fd >= 0 {
                let obs_path = observe_sock.clone().unwrap_or_default();
                let out = observe::connect_observe_sock(&obs_path).unwrap_or(-1);
                if out < 0 {
                    let msg = format!(
                        "{{\"observe_init_error\":\"connect {}: {}\"}}\n",
                        obs_path,
                        std::io::Error::last_os_error()
                    );
                    let _ = sys::write_all(2, msg.as_bytes());
                } else if let Some(ref enc) = encoded_cmd {
                    observe::emit_header(out, enc);
                }
                observe::supervise_stock(
                    child,
                    notify_fd,
                    out,
                    encoded_cmd.as_deref(),
                    host_proc_fd,
                );
                if out >= 0 {
                    sys::close_fd(out);
                }
                sys::close_fd(notify_fd);
            }
        }
        if host_proc_fd >= 0 {
            sys::close_fd(host_proc_fd);
        }
        let mut status: libc::c_int = 0;
        loop {
            let r = unsafe { libc::waitpid(child, &mut status, 0) };
            if r < 0 && sys::errno() == libc::EINTR {
                continue;
            }
            if r < 0 {
                sys::die_errno("apply-seccomp: waitpid");
            }
            break;
        }
        exit_code(sys::status_exit(status));
    }

    // Inner init (PID 1 in the nested PID namespace).
    if sp[0] >= 0 {
        sys::close_fd(sp[0]);
    }
    if sys::prctl(sys::PR_SET_DUMPABLE, 0, 0, 0, 0) < 0 {
        sys::die_errno("apply-seccomp: prctl(PR_SET_DUMPABLE)");
    }
    let c_root = sys::cstr("/");
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c_root.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } < 0
    {
        sys::die_errno("apply-seccomp: mount(MS_PRIVATE)");
    }
    let c_proc_src = sys::cstr("proc");
    let c_proc_dst = sys::cstr("/proc");
    let c_proc_fs = sys::cstr("proc");
    let r = unsafe {
        libc::mount(
            c_proc_src.as_ptr(),
            c_proc_dst.as_ptr(),
            c_proc_fs.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        )
    };
    if r < 0 && sys::errno() != libc::EPERM {
        sys::die_errno("apply-seccomp: mount(/proc)");
    }
    if !allow_nested_userns && made_userns {
        if let Err(e) = sys::write_file("/proc/sys/user/max_user_namespaces", "0") {
            if sys::read_env("SRT_DEBUG").is_some() {
                let msg = format!(
                    "apply-seccomp: could not set user.max_user_namespaces ({e}); the seccomp filter alone keeps the command from making namespaces\n"
                );
                let _ = sys::write_all(2, msg.as_bytes());
            }
        }
    }
    if sys::prctl(sys::PR_CAP_AMBIENT, sys::PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) < 0 {
        sys::die_errno("apply-seccomp: prctl(PR_CAP_AMBIENT_CLEAR_ALL)");
    }

    let worker = unsafe { libc::fork() };
    if worker < 0 {
        sys::die_errno("apply-seccomp: fork(worker)");
    }
    if worker > 0 {
        // Inner init reaper.
        if sp[1] >= 0 {
            sys::close_fd(sp[1]);
        }
        if conn_fd >= 0 {
            sys::close_fd(conn_fd);
        }
        if host_proc_fd >= 0 {
            sys::close_fd(host_proc_fd);
        }
        install_forwarders(worker);
        exit_code(reap_until(worker));
    }

    // Worker (inner PID 2).
    if host_proc_fd >= 0 {
        sys::close_fd(host_proc_fd);
    }
    for name in [
        "SRT_OBSERVE_SOCK",
        "SRT_ENCODED_CMD",
        "SRT_ALLOW_NESTED_USERNS",
        "PI_SOCK_HANDOFF",
        "PI_SOCK_LOG",
        "PI_SOCK_NET",
        "PI_SOCK_REAL_BWRAP",
    ] {
        sys::unset_env(name);
    }
    if sys::prctl(sys::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
        sys::die_errno("apply-seccomp: prctl(PR_SET_NO_NEW_PRIVS)");
    }

    let broker = conn_fd >= 0;
    let observe_active = observe_sock.is_some();

    if broker {
        let listen = bpf::listen_filter(true, observe_active);
        let lfd = match sys::install_filter(&listen, true) {
            Ok(fd) => fd,
            Err(e) => sys::die(&format!(
                "apply-seccomp: seccomp(NEW_LISTENER, connect): {e}"
            )),
        };
        if !allow_nested_userns {
            install_static(&bpf::namespace_filter(), "namespaces");
        }
        install_static(&bpf::broker_unix_filter(), "unix/broker");

        if let Err(e) = sys::send_fd(conn_fd, lfd, b'L') {
            sys::die(&format!("apply-seccomp: handoff sendmsg: {e}"));
        }
        match sys::read_one(conn_fd) {
            Ok(b'K') => {}
            Ok(_) => sys::die("apply-seccomp: handoff rejected by supervisor"),
            Err(e) => sys::die(&format!("apply-seccomp: handoff ack failed: {e}")),
        }
        sys::close_fd(lfd);
        sys::close_fd(conn_fd);
    } else {
        if stock_observe && sp[1] >= 0 {
            if !supports_continue() {
                let _ = sys::write_all(sp[1], b"E");
            } else {
                let filt = bpf::listen_filter(false, true);
                match sys::install_filter(&filt, true) {
                    Ok(nfd) => {
                        if let Err(e) = sys::send_fd(sp[1], nfd, b'F') {
                            let msg = format!("apply-seccomp: observe sendmsg failed: {e}\n");
                            let _ = sys::write_all(2, msg.as_bytes());
                            exit_code(125);
                        }
                        sys::close_fd(nfd);
                    }
                    Err(_) => {
                        let _ = sys::write_all(sp[1], b"E");
                    }
                }
            }
            sys::close_fd(sp[1]);
            sp[1] = -1;
        }
        if !allow_nested_userns {
            install_static(&bpf::namespace_filter(), "namespaces");
        }
        install_static(&bpf::stock_unix_filter(), "unix");
        if conn_fd >= 0 {
            sys::close_fd(conn_fd);
        }
        if sp[1] >= 0 {
            sys::close_fd(sp[1]);
        }
        let _ = arch::AUDIT_ARCH;
    }

    let (cargs, ptrs) = build_argv(&command_argv);
    unsafe {
        libc::execvp(ptrs[0], ptrs.as_ptr());
    }
    let _ = cargs;
    sys::die_errno("apply-seccomp: execvp");
}
