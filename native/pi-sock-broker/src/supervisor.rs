//! Host-side supervisor: replaces bwrap, injects the handoff socket, and
//! mediates seccomp-notify connect() calls for the sandboxed command.

use crate::observe;
use crate::sys::{self, arch, SeccompNotif, SockFilter};
use std::ffi::{CString, OsStr, OsString};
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

fn exit_code(code: i32) -> ! {
    unsafe { libc::_exit(code) }
}

fn strip_pi_env() {
    let names: Vec<OsString> = std::env::vars_os()
        .map(|(k, _)| k)
        .filter(|k| k.as_bytes().starts_with(b"PI_SOCK_"))
        .collect();
    for n in names {
        if let Ok(c) = CString::new(n.as_bytes()) {
            unsafe {
                libc::unsetenv(c.as_ptr());
            }
        }
    }
}

fn exec_bwrap(real: &OsStr, args: &[OsString]) -> ! {
    let mut argv: Vec<CString> = Vec::with_capacity(args.len() + 1);
    argv.push(CString::new(real.as_bytes()).unwrap_or_else(|_| CString::new("bwrap").unwrap()));
    for a in args {
        argv.push(CString::new(a.as_bytes()).unwrap_or_else(|_| CString::new("").unwrap()));
    }
    let mut ptrs: Vec<*const libc::c_char> = argv.iter().map(|c| c.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    unsafe {
        libc::execvp(ptrs[0], ptrs.as_ptr());
    }
    sys::die_errno("pi-sock-broker: exec bwrap");
}

fn arg_str_eq(a: &OsStr, s: &str) -> bool {
    a.as_bytes() == s.as_bytes()
}

#[derive(Clone)]
struct AllowEntry {
    path: Vec<u8>,
    dev: u64,
    ino: u64,
}

struct Handoff {
    dir: String,
    path: String,
    listen_fd: i32,
}

fn cleanup_handoff(h: &Handoff) {
    if h.listen_fd >= 0 {
        sys::close_fd(h.listen_fd);
    }
    let cpath = sys::cstr(&h.path);
    unsafe {
        libc::unlink(cpath.as_ptr());
    }
    let cdir = sys::cstr(&h.dir);
    unsafe {
        libc::rmdir(cdir.as_ptr());
    }
}

fn create_handoff() -> Handoff {
    let base = if std::path::Path::new("/tmp").is_dir() {
        "/tmp".to_string()
    } else {
        std::env::temp_dir().to_string_lossy().into_owned()
    };
    let pid = std::process::id();
    for attempt in 0..100u32 {
        let dir = format!("{base}/pi-sb-{pid}-{attempt}");
        let cdir = sys::cstr(&dir);
        let r = unsafe { libc::mkdir(cdir.as_ptr(), 0o700) };
        if r < 0 {
            continue;
        }
        let path = format!("{dir}/s");
        if path.len() >= 100 {
            let _ = std::fs::remove_dir(&dir);
            sys::die("pi-sock-broker: handoff path too long for AF_UNIX");
        }
        let (addr, len) = match sys::make_sockaddr_un(path.as_bytes()) {
            Some(v) => v,
            None => {
                let _ = std::fs::remove_dir(&dir);
                continue;
            }
        };
        let fd = match sys::unix_socket(libc::SOCK_STREAM, true) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = std::fs::remove_dir(&dir);
                sys::die(&format!("pi-sock-broker: handoff socket: {e}"));
            }
        };
        let br = unsafe { libc::bind(fd, &addr as *const _ as *const libc::sockaddr, len) };
        if br < 0 || unsafe { libc::listen(fd, 1) } < 0 {
            let e = std::io::Error::last_os_error();
            sys::close_fd(fd);
            let _ = std::fs::remove_dir(&dir);
            sys::die(&format!("pi-sock-broker: bind/listen handoff: {e}"));
        }
        return Handoff {
            dir,
            path,
            listen_fd: fd,
        };
    }
    sys::die("pi-sock-broker: cannot create handoff directory");
}

fn fstat_fd(fd: i32) -> Option<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } == 0 {
        Some(st)
    } else {
        None
    }
}

fn is_socket_mode(mode: libc::mode_t) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFSOCK
}

fn pin_allowlist() -> Vec<AllowEntry> {
    let mut out = Vec::new();
    for i in 0..64 {
        let name = format!("PI_SOCK_ALLOW_{i}");
        let Some(v) = std::env::var_os(&name) else {
            break;
        };
        let bytes = v.as_bytes().to_vec();
        if bytes.is_empty() {
            break;
        }
        if bytes.len() >= 108 || bytes[0] != b'/' || bytes.contains(&0) {
            continue;
        }
        let fd = match sys::open_path(&String::from_utf8_lossy(&bytes), sys::O_PATH | libc::O_NOFOLLOW) {
            Ok(fd) => fd,
            Err(_) => continue,
        };
        let ok = fstat_fd(fd).and_then(|st| {
            if is_socket_mode(st.st_mode) {
                Some(AllowEntry {
                    path: bytes.clone(),
                    dev: st.st_dev as u64,
                    ino: st.st_ino as u64,
                })
            } else {
                None
            }
        });
        sys::close_fd(fd);
        if let Some(e) = ok {
            out.push(e);
        }
    }
    out
}

fn getenv_string(name: &str) -> Option<String> {
    std::env::var_os(name).map(|v| v.to_string_lossy().into_owned()).filter(|s| !s.is_empty())
}

struct State {
    notify_fd: i32,
    allow: Vec<AllowEntry>,
    net_open: bool,
    log_fd: i32,
    observe_out: i32,
    observe_enc: Option<String>,
    proc_fd: i32,
}

impl State {
    fn log(&self, line: &str) {
        if self.log_fd < 0 {
            return;
        }
        let mut b = Vec::with_capacity(line.len() + 1);
        b.extend_from_slice(line.as_bytes());
        b.push(b'\n');
        let _ = sys::write_all(self.log_fd, &b);
    }

    fn respond_deny(&self, id: u64, errno: i32, reason: &str, family: i32, path: Option<&[u8]>) {
        let _ = sys::notif_send(self.notify_fd, id, 0, -errno, 0);
        if self.log_fd >= 0 {
            let p = path
                .map(|p| format!(" path=\"{}\"", escape_log(p)))
                .unwrap_or_default();
            self.log(&format!(
                "family={family} verdict=DENY reason={reason}{p}"
            ));
        }
    }

    fn respond_allow(&self, id: u64, reason: &str, family: i32, path: Option<&[u8]>) {
        let _ = sys::notif_send(self.notify_fd, id, 0, 0, 0);
        if self.log_fd >= 0 {
            let p = path
                .map(|p| format!(" path=\"{}\"", escape_log(p)))
                .unwrap_or_default();
            self.log(&format!(
                "family={family} verdict=ALLOW reason={reason}{p}"
            ));
        }
    }
}

fn escape_log(src: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    for &c in src {
        if c < 0x20 || c == 0x7f || c == b'"' || c == b'\\' {
            out.push_str("\\x");
            out.push(HEX[(c >> 4) as usize] as char);
            out.push(HEX[(c & 0xf) as usize] as char);
        } else {
            out.push(c as char);
        }
    }
    out
}

fn getsockopt_i32(fd: i32, level: i32, name: i32) -> Option<i32> {
    let mut val: i32 = 0;
    let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            &mut val as *mut i32 as *mut libc::c_void,
            &mut len,
        )
    };
    if r == 0 {
        Some(val)
    } else {
        None
    }
}

fn read_tracee_memory(pid: i32, addr: u64, len: usize) -> Option<Vec<u8>> {
    if addr == 0 || len == 0 || len > 4096 {
        return None;
    }
    let path = format!("/proc/{pid}/mem");
    let c = sys::cstr(&path);
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let n = unsafe {
        libc::pread(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            len,
            addr as libc::off_t,
        )
    };
    sys::close_fd(fd);
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(buf)
}

fn resolve_tgid(tid: i32) -> Option<i32> {
    let text = sys::read_file_string(&format!("/proc/{tid}/status"))?;
    let mut tgid = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            tgid = rest.trim().parse::<i32>().ok();
            break;
        }
    }
    let tgid = tgid?;
    if tgid <= 0 {
        return None;
    }
    if !std::path::Path::new(&format!("/proc/{tgid}/task/{tid}")).exists() {
        return None;
    }
    Some(tgid)
}

fn open_pidfd_for_tid(tid: i32) -> Option<(i32, Option<i32>)> {
    // Kernels >= 6.9 take a thread-directed pidfd directly.
    if let Ok(fd) = sys::pidfd_open(tid, sys::PIDFD_THREAD) {
        return Some((fd, None));
    }
    // A leader TID opens without the thread flag.
    if let Ok(fd) = sys::pidfd_open(tid, 0) {
        return Some((fd, None));
    }
    // Pre-6.9 worker thread: resolve the thread-group leader, then require
    // kcmp to prove the shared fd table before trusting the captured fd.
    let tgid = resolve_tgid(tid)?;
    if tgid == tid {
        return None;
    }
    let fd = sys::pidfd_open(tgid, 0).ok()?;
    Some((fd, Some(tgid)))
}

fn parse_unix_path(buf: &[u8]) -> Option<Vec<u8>> {
    if buf.len() < 2 {
        return None;
    }
    let fam = u16::from_ne_bytes([buf[0], buf[1]]);
    if fam != libc::AF_UNIX as u16 {
        return None;
    }
    let max = buf.len().min(2 + 108);
    let slice = &buf[2..max];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let path = &slice[..end];
    if path.is_empty() || path[0] != b'/' {
        return None;
    }
    Some(path.to_vec())
}

fn loopback_allowed(fam: i32, buf: &[u8]) -> bool {
    match fam {
        f if f == libc::AF_INET => {
            if buf.len() < 16 {
                return false;
            }
            if u16::from_ne_bytes([buf[0], buf[1]]) != libc::AF_INET as u16 {
                return false;
            }
            buf[4] == 127
        }
        f if f == libc::AF_INET6 => {
            if buf.len() < 24 {
                return false;
            }
            if u16::from_ne_bytes([buf[0], buf[1]]) != libc::AF_INET6 as u16 {
                return false;
            }
            let a = &buf[8..24];
            let is_v6_lo = a[..15].iter().all(|&b| b == 0) && a[15] == 1;
            let is_v4_mapped_lo =
                a[..10].iter().all(|&b| b == 0) && a[10] == 0xff && a[11] == 0xff && a[12] == 127;
            let is_v4_compat_lo = a[..12].iter().all(|&b| b == 0) && a[12] == 127;
            is_v6_lo || is_v4_mapped_lo || is_v4_compat_lo
        }
        _ => false,
    }
}

impl State {
    fn handle_connect(&mut self, req: &SeccompNotif) {
        let id = req.id;
        let pid = req.pid as i32;
        let sockfd = req.data.args[0] as u32 as i32;
        let addr_ptr = req.data.args[1];
        let addr_len = req.data.args[2] as usize;

        if addr_len < 2 {
            self.respond_deny(id, libc::EACCES, "bad-addrlen", -1, None);
            return;
        }

        let (pidfd, leader) = match open_pidfd_for_tid(pid) {
            Some(v) => v,
            None => {
                self.respond_deny(id, libc::EACCES, "pidfd-open", -1, None);
                return;
            }
        };
        let sfd = match sys::pidfd_getfd(pidfd, sockfd) {
            Ok(fd) => fd,
            Err(_) => {
                sys::close_fd(pidfd);
                self.respond_deny(id, libc::EACCES, "pidfd-getfd", -1, None);
                return;
            }
        };
        if leader.is_some() {
            // Shared fd table required: kcmp compares the captured fd with
            // the worker thread's own fd number (tid, not the leader).
            // Nonzero or an error fails closed.
            match sys::kcmp_files(unsafe { libc::getpid() }, pid, sfd as u64, sockfd as u64) {
                Ok(0) => {}
                _ => {
                    sys::close_fd(sfd);
                    sys::close_fd(pidfd);
                    self.respond_deny(id, libc::EACCES, "fd-table-mismatch", -1, None);
                    return;
                }
            }
        }

        let fam = getsockopt_i32(sfd, libc::SOL_SOCKET, sys::SO_DOMAIN).unwrap_or(-1);
        let stype = getsockopt_i32(sfd, libc::SOL_SOCKET, libc::SO_TYPE).unwrap_or(-1);
        if fam < 0 || stype < 0 {
            sys::close_fd(sfd);
            sys::close_fd(pidfd);
            self.respond_deny(id, libc::EACCES, "so-domain-unreadable", fam, None);
            return;
        }
        if !sys::notif_id_valid(self.notify_fd, id) {
            sys::close_fd(sfd);
            sys::close_fd(pidfd);
            return;
        }
        let n = addr_len.min(128);
        let Some(buf) = read_tracee_memory(pid, addr_ptr, n) else {
            sys::close_fd(sfd);
            sys::close_fd(pidfd);
            self.respond_deny(id, libc::EACCES, "addr-unreadable", fam, None);
            return;
        };

        match fam {
            f if f == libc::AF_UNIX => self.handle_unix(id, sfd, sockfd, stype, &buf),
            f if f == libc::AF_INET || f == libc::AF_INET6 => {
                self.handle_inet(id, sfd, fam, &buf)
            }
            _ => self.respond_deny(id, libc::EACCES, "family-not-allowed", fam, None),
        }

        sys::close_fd(sfd);
        sys::close_fd(pidfd);
    }

    fn handle_unix(&mut self, id: u64, _sfd: i32, target_fd: i32, stype: i32, buf: &[u8]) {
        let Some(path) = parse_unix_path(buf) else {
            self.respond_deny(id, libc::EACCES, "unix-path-invalid", libc::AF_UNIX, None);
            return;
        };
        if stype != libc::SOCK_STREAM && stype != libc::SOCK_SEQPACKET {
            self.respond_deny(id, libc::EACCES, "unix-type-not-allowed", libc::AF_UNIX, Some(&path));
            return;
        }
        let Some(entry) = self.allow.iter().find(|e| e.path == path).cloned() else {
            self.respond_deny(id, libc::EACCES, "not-in-allowlist", libc::AF_UNIX, Some(&path));
            return;
        };
        let ofd = match sys::open_path(
            &String::from_utf8_lossy(&entry.path),
            sys::O_PATH | libc::O_NOFOLLOW,
        ) {
            Ok(fd) => fd,
            Err(_) => {
                self.respond_deny(id, libc::EACCES, "pin-open-failed", libc::AF_UNIX, Some(&path));
                return;
            }
        };
        let same = fstat_fd(ofd)
            .map(|st| {
                is_socket_mode(st.st_mode)
                    && st.st_dev as u64 == entry.dev
                    && st.st_ino as u64 == entry.ino
            })
            .unwrap_or(false);
        if !same {
            sys::close_fd(ofd);
            self.respond_deny(id, libc::EACCES, "pin-mismatch", libc::AF_UNIX, Some(&path));
            return;
        }
        let proc_path = format!("/proc/self/fd/{ofd}");
        let connected = match sys::connect_unix_path(proc_path.as_bytes(), stype, true) {
            Ok(fd) => fd,
            Err(e) => {
                sys::close_fd(ofd);
                let err = e.raw_os_error().unwrap_or(libc::EACCES);
                self.respond_deny(id, err, "host-connect-failed", libc::AF_UNIX, Some(&path));
                return;
            }
        };
        sys::close_fd(ofd);
        // Replace the tracee's socket fd atomically, then complete connect().
        if let Err(e) = sys::notif_addfd(self.notify_fd, id, connected, target_fd) {
            sys::close_fd(connected);
            let code = e.raw_os_error().unwrap_or(libc::EACCES);
            if code == libc::ENOENT {
                return;
            }
            self.respond_deny(id, code, "addfd-failed", libc::AF_UNIX, Some(&path));
            return;
        }
        sys::close_fd(connected);
        self.respond_allow(id, "allowlisted", libc::AF_UNIX, Some(&path));
    }

    fn handle_inet(&mut self, id: u64, sfd: i32, fam: i32, buf: &[u8]) {
        let (min_len, conn_len) = if fam == libc::AF_INET {
            (16usize, 16usize)
        } else {
            (28usize, 28usize)
        };
        if buf.len() < min_len {
            self.respond_deny(id, libc::EACCES, "inet-addr-too-short", fam, None);
            return;
        }
        if u16::from_ne_bytes([buf[0], buf[1]]) != fam as u16 {
            self.respond_deny(id, libc::EACCES, "family-mismatch", fam, None);
            return;
        }
        if !self.net_open && !loopback_allowed(fam, buf) {
            self.respond_deny(id, libc::EACCES, "inet-not-loopback", fam, None);
            return;
        }
        let r = unsafe {
            libc::connect(
                sfd,
                buf.as_ptr() as *const libc::sockaddr,
                conn_len as libc::socklen_t,
            )
        };
        if r == 0 {
            self.respond_allow(id, "inet-emulated", fam, None);
        } else {
            let e = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EACCES);
            if e == libc::EINPROGRESS {
                let _ = sys::notif_send(self.notify_fd, id, 0, -libc::EINPROGRESS, 0);
                if self.log_fd >= 0 {
                    self.log(&format!(
                        "family={fam} verdict=ALLOW reason=inet-emulated connect_rc=EINPROGRESS"
                    ));
                }
            } else {
                self.respond_deny(id, e, "inet-connect-failed", fam, None);
            }
        }
    }
}

fn parse_bwrap_setenv(args: &[OsString], key: &str) -> Option<String> {
    let mut i = 0;
    while i + 2 < args.len() {
        if arg_str_eq(&args[i], "--setenv") && arg_str_eq(&args[i + 1], key) {
            return Some(args[i + 2].to_string_lossy().into_owned());
        }
        i += 1;
    }
    None
}

fn insert_before_separator(args: &mut Vec<OsString>, extra: &[&str]) {
    let pos = args
        .iter()
        .position(|a| arg_str_eq(a, "--"))
        .unwrap_or(args.len());
    for (n, e) in extra.iter().enumerate() {
        args.insert(pos + n, OsString::from(e));
    }
}

pub fn run() -> ! {
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let real_bwrap = match std::env::var_os("PI_SOCK_REAL_BWRAP") {
        Some(v) if !v.is_empty() => v,
        _ => sys::die("pi-sock-broker: PI_SOCK_REAL_BWRAP unset"),
    };
    let net_open = getenv_string("PI_SOCK_NET").as_deref() == Some("open");
    let log_path = getenv_string("PI_SOCK_LOG");
    let allow = pin_allowlist();
    let observe_sock = parse_bwrap_setenv(&args, "SRT_OBSERVE_SOCK");
    let observe_enc = parse_bwrap_setenv(&args, "SRT_ENCODED_CMD");
    let allow_empty = match std::env::var_os("PI_SOCK_ALLOW_0") {
        None => true,
        Some(v) => v.is_empty(),
    };
    strip_pi_env();

    if allow_empty || allow.is_empty() {
        // Stock behavior: no supervisor process, no handoff socket.
        exec_bwrap(&real_bwrap, &args);
    }

    let handoff = create_handoff();
    let extra_vec: Vec<String> = vec![
        "--bind".to_string(),
        handoff.path.clone(),
        handoff.path.clone(),
        "--setenv".to_string(),
        "PI_SOCK_HANDOFF".to_string(),
        handoff.path.clone(),
    ];
    let extra_refs: Vec<&str> = extra_vec.iter().map(|s| s.as_str()).collect();
    insert_before_separator(&mut args, &extra_refs);

    let child = unsafe { libc::fork() };
    if child < 0 {
        sys::die_errno("pi-sock-broker: fork");
    }
    if child == 0 {
        sys::close_fd(handoff.listen_fd);
        exec_bwrap(&real_bwrap, &args);
    }

    install_forwarders(child);
    let pidfd = sys::pidfd_open(child, 0).unwrap_or(-1);

    // Wait for the loader's handoff connection, or for bwrap to exit.
    let mut conn = -1;
    loop {
        let mut fds = [
            libc::pollfd {
                fd: handoff.listen_fd,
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
        let tmo = if pidfd >= 0 { -1 } else { 100 };
        let pr = unsafe { libc::poll(fds.as_mut_ptr(), nfds, tmo) };
        if pr < 0 && sys::errno() != libc::EINTR {
            break;
        }
        if pr > 0 && fds[0].revents & libc::POLLIN != 0 {
            let c = unsafe { libc::accept(handoff.listen_fd, std::ptr::null_mut(), std::ptr::null_mut()) };
            if c >= 0 {
                conn = c;
                break;
            }
        }
        if pidfd >= 0 && (fds[1].revents != 0 || pr == 0) {
            // Child exited before the loader connected (e.g. a command
            // wrapper that never runs apply-seccomp).
            break;
        }
        if pidfd < 0 {
            let mut status: libc::c_int = 0;
            let r = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
            if r == child {
                cleanup_handoff(&handoff);
                exit_code(sys::status_exit(status));
            }
        }
    }

    let listen_fd = handoff.listen_fd;
    cleanup_handoff(&Handoff {
        dir: handoff.dir.clone(),
        path: handoff.path.clone(),
        listen_fd: -1,
    });
    sys::close_fd(listen_fd);

    if conn < 0 {
        let mut status: libc::c_int = 0;
        loop {
            let r = unsafe { libc::waitpid(child, &mut status, 0) };
            if r < 0 && sys::errno() == libc::EINTR {
                continue;
            }
            break;
        }
        exit_code(sys::status_exit(status));
    }

    let (_, lfd) = match sys::recv_fd(conn) {
        Ok(v) => v,
        Err(e) => sys::die(&format!("pi-sock-broker: handoff recv: {e}")),
    };
    if lfd < 0 {
        sys::die("pi-sock-broker: handoff carried no listener fd");
    }
    // The listener must be a seccomp notify fd, not an arbitrary fd.
    let link = sys::readlink_to_string(&format!("/proc/self/fd/{lfd}")).unwrap_or_default();
    if !link.contains("seccomp") {
        sys::die(&format!("pi-sock-broker: handoff fd is not a seccomp listener ({link})"));
    }
    if let Err(e) = sys::write_all(conn, b"K") {
        sys::die(&format!("pi-sock-broker: handoff ack: {e}"));
    }
    sys::close_fd(conn);

    let observe_out = observe_sock
        .as_deref()
        .and_then(observe::connect_observe_sock)
        .unwrap_or(-1);
    if observe_out >= 0 {
        if let Some(ref enc) = observe_enc {
            observe::emit_header(observe_out, enc);
        }
    } else if let Some(ref p) = observe_sock {
        let msg = format!(
            "{{\"observe_init_error\":\"connect {}: {}\"}}\n",
            p,
            std::io::Error::last_os_error()
        );
        let _ = sys::write_all(2, msg.as_bytes());
    }
    let log_fd = log_path
        .as_deref()
        .and_then(|p| {
            let c = sys::cstr(p);
            let fd = unsafe {
                libc::open(
                    c.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd >= 0 { Some(fd) } else { None }
        })
        .unwrap_or(-1);
    let proc_fd = sys::open_path("/proc", sys::O_PATH | libc::O_DIRECTORY).unwrap_or(-1);

    let mut state = State {
        notify_fd: lfd,
        allow,
        net_open,
        log_fd,
        observe_out,
        observe_enc,
        proc_fd,
    };

    loop {
        let mut fds = [
            libc::pollfd {
                fd: lfd,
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
        let tmo = if pidfd >= 0 { -1 } else { 100 };
        let pr = unsafe { libc::poll(fds.as_mut_ptr(), nfds, tmo) };
        if pr < 0 {
            if sys::errno() == libc::EINTR {
                continue;
            }
            break;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            let mut req = SeccompNotif::default();
            match sys::notif_recv(lfd, &mut req) {
                Ok(()) => {
                    let nr = req.data.nr;
                    if nr == arch::CONNECT {
                        state.handle_connect(&req);
                    } else if observe::find_call(nr).is_some() {
                        observe::handle_observe(
                            lfd,
                            &req,
                            state.observe_out,
                            state.observe_enc.as_deref(),
                            state.proc_fd,
                        );
                    } else {
                        let _ = sys::notif_send(lfd, req.id, 0, -libc::EPERM, 0);
                    }
                }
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
        } else {
            let mut status: libc::c_int = 0;
            let r = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
            if r == child {
                break;
            }
        }
    }

    if pidfd >= 0 {
        sys::close_fd(pidfd);
    }
    sys::close_fd(lfd);
    if observe_out >= 0 {
        sys::close_fd(observe_out);
    }
    if log_fd >= 0 {
        sys::close_fd(log_fd);
    }
    if proc_fd >= 0 {
        sys::close_fd(proc_fd);
    }

    let mut status: libc::c_int = 0;
    loop {
        let r = unsafe { libc::waitpid(child, &mut status, 0) };
        if r < 0 && sys::errno() == libc::EINTR {
            continue;
        }
        break;
    }
    exit_code(sys::status_exit(status));
}

// Keep unused import on aarch64/x86_64 builds quiet.
#[allow(dead_code)]
fn _filter_ref(_f: &[SockFilter]) {}
