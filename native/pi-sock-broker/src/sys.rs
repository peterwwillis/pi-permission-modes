//! Thin Linux syscall and libc helpers shared by the loader and supervisor.
#![allow(dead_code)]

use std::ffi::{CString, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt;

pub const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
pub const SECCOMP_GET_ACTION_AVAIL: libc::c_uint = 2;
pub const SECCOMP_GET_NOTIF_SIZES: libc::c_uint = 3;

pub const SECCOMP_FILTER_FLAG_TSYNC_ESRCH: libc::c_ulong = 1 << 4;
pub const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_ulong = 1 << 3;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

pub const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;
pub const SECCOMP_ADDFD_FLAG_SETFD: u32 = 1;

pub const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
pub const PR_SET_SECCOMP: libc::c_int = 22;
pub const PR_SET_DUMPABLE: libc::c_int = 4;
pub const PR_CAP_AMBIENT: libc::c_int = 47;
pub const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
pub const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

pub const O_PATH: libc::c_int = 0o10_000_000;
pub const PIDFD_THREAD: libc::c_uint = libc::O_EXCL as libc::c_uint;
pub const SO_DOMAIN: libc::c_int = 39;
pub const KCMP_FILE: libc::c_int = 0;

pub const SOCK_TYPE_MASK: u32 = 0xf;
pub const SOCK_DGRAM: u32 = 2;

pub const AT_FDCWD: libc::c_int = -100;

// _IOC calculations for linux/seccomp.h ioctls. The request type differs
// between glibc (c_ulong) and musl (c_int) in the libc crate.
#[cfg(target_env = "musl")]
type IoctlReq = libc::c_int;
#[cfg(not(target_env = "musl"))]
type IoctlReq = libc::c_ulong;

const fn ioc(dir: u32, ty: u32, nr: u32, size: u32) -> IoctlReq {
    ((dir << 30) | (size << 16) | (ty << 8) | nr) as IoctlReq
}
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
const SECCOMP_IOC_MAGIC: u32 = b'!' as u32;

pub const SECCOMP_IOCTL_NOTIF_RECV: IoctlReq =
    ioc(IOC_READ | IOC_WRITE, SECCOMP_IOC_MAGIC, 0, 80);
pub const SECCOMP_IOCTL_NOTIF_SEND: IoctlReq =
    ioc(IOC_READ | IOC_WRITE, SECCOMP_IOC_MAGIC, 1, 24);
pub const SECCOMP_IOCTL_NOTIF_ID_VALID: IoctlReq = ioc(IOC_WRITE, SECCOMP_IOC_MAGIC, 2, 8);
pub const SECCOMP_IOCTL_NOTIF_ADDFD: IoctlReq = ioc(IOC_WRITE, SECCOMP_IOC_MAGIC, 3, 24);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[repr(C)]
pub struct SockFprog {
    pub len: u16,
    pub filter: *const SockFilter,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SeccompNotif {
    pub id: u64,
    pub pid: u32,
    pub flags: u32,
    pub data: SeccompData,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SeccompNotifResp {
    pub id: u64,
    pub val: i64,
    pub error: i32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SeccompNotifAddfd {
    pub id: u64,
    pub flags: u32,
    pub srcfd: u32,
    pub newfd: u32,
    pub newfd_flags: u32,
}

pub fn errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

pub fn set_errno(e: i32) {
    unsafe {
        *libc::__errno_location() = e;
    }
}

pub fn cstr(s: &str) -> CString {
    CString::new(s.as_bytes()).unwrap_or_else(|_| CString::new("").unwrap())
}

pub fn read_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

pub fn unset_env(name: &str) {
    if let Ok(c) = CString::new(name) {
        unsafe {
            libc::unsetenv(c.as_ptr());
        }
    }
}

pub fn die(msg: &str) -> ! {
    let line = format!("pi-sock-broker: {msg}\n");
    unsafe {
        let _ = libc::write(2, line.as_ptr() as *const libc::c_void, line.len());
    }
    unsafe { libc::_exit(1) }
}

pub fn die_errno(msg: &str) -> ! {
    let e = io::Error::last_os_error();
    die(&format!("{msg}: {e}"));
}

pub fn prctl(option: libc::c_int, a2: libc::c_ulong, a3: libc::c_ulong, a4: libc::c_ulong, a5: libc::c_ulong) -> libc::c_int {
    unsafe { libc::prctl(option, a2, a3, a4, a5) }
}

pub fn seccomp_sys(op: libc::c_uint, flags: libc::c_ulong, args: *mut libc::c_void) -> libc::c_long {
    unsafe { libc::syscall(libc::SYS_seccomp, op as libc::c_long, flags as libc::c_long, args) }
}

pub fn install_filter(prog: &[SockFilter], new_listener: bool) -> io::Result<i32> {
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    if new_listener {
        let fd = seccomp_sys(
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &fprog as *const SockFprog as *mut libc::c_void,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd as i32)
    } else {
        let r = prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &fprog as *const SockFprog as libc::c_ulong,
            0,
            0,
        );
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(-1)
    }
}

pub fn write_file(path: &str, content: &str) -> io::Result<()> {
    let c = cstr(path);
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let bytes = content.as_bytes();
    let n = unsafe { libc::write(fd, bytes.as_ptr() as *const libc::c_void, bytes.len()) };
    let saved = errno();
    unsafe {
        libc::close(fd);
    }
    if n != bytes.len() as isize {
        return Err(if n < 0 {
            io::Error::from_raw_os_error(saved)
        } else {
            io::Error::from_raw_os_error(libc::EIO)
        });
    }
    Ok(())
}

pub fn status_exit(status: libc::c_int) -> i32 {
    let sig = status & 0x7f;
    if sig == 0 {
        (status >> 8) & 0xff
    } else if sig != 0x7f {
        128 + sig
    } else {
        1
    }
}

#[repr(C, align(8))]
struct ControlBuf([u8; 64]);

pub fn send_fd(sock: i32, fd: i32, byte: u8) -> io::Result<()> {
    let mut buf = [byte];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut ctrl = ControlBuf([0u8; 64]);
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) as usize };
    if space > ctrl.0.len() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut hdr: libc::cmsghdr = unsafe { std::mem::zeroed() };
    hdr.cmsg_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) } as _;
    hdr.cmsg_level = libc::SOL_SOCKET;
    hdr.cmsg_type = libc::SCM_RIGHTS;
    unsafe {
        std::ptr::write_unaligned(ctrl.0.as_mut_ptr() as *mut libc::cmsghdr, hdr);
        let data = ctrl.0.as_mut_ptr().add(libc::CMSG_LEN(0) as usize);
        std::ptr::write_unaligned(data as *mut i32, fd);
    }
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = space as _;
    let r = unsafe { libc::sendmsg(sock, &msg, 0) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn recv_fd(sock: i32) -> io::Result<(u8, i32)> {
    let mut buf = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut ctrl = ControlBuf([0u8; 64]);
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) as usize };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = space as _;
    let r = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if r <= 0 {
        return Err(if r == 0 {
            io::Error::from_raw_os_error(libc::EPIPE)
        } else {
            io::Error::last_os_error()
        });
    }
    let mut fd = -1;
    if msg.msg_controllen as usize >= std::mem::size_of::<libc::cmsghdr>() {
        let hdr = unsafe { std::ptr::read_unaligned(ctrl.0.as_ptr() as *const libc::cmsghdr) };
        if hdr.cmsg_level == libc::SOL_SOCKET
            && hdr.cmsg_type == libc::SCM_RIGHTS
            && (hdr.cmsg_len as usize) >= unsafe { libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as usize }
        {
            let data = unsafe { ctrl.0.as_ptr().add(libc::CMSG_LEN(0) as usize) };
            fd = unsafe { std::ptr::read_unaligned(data as *const i32) };
        }
    }
    Ok((buf[0], fd))
}

pub fn pidfd_open(pid: i32, flags: u32) -> io::Result<i32> {
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_long, flags as libc::c_long) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as i32)
    }
}

pub fn pidfd_getfd(pidfd: i32, targetfd: i32) -> io::Result<i32> {
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_getfd,
            pidfd as libc::c_long,
            targetfd as libc::c_long,
            0 as libc::c_long,
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as i32)
    }
}

pub fn kcmp_files(pid1: i32, pid2: i32, idx1: u64, idx2: u64) -> io::Result<i64> {
    let r = unsafe {
        libc::syscall(
            libc::SYS_kcmp,
            pid1 as libc::c_long,
            pid2 as libc::c_long,
            KCMP_FILE as libc::c_long,
            idx1 as libc::c_long,
            idx2 as libc::c_long,
        )
    };
    if r < 0 {
        // kcmp returns positive differences and negative errno is returned via -1.
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EPERM) || e.raw_os_error() == Some(libc::ENOSYS) {
            return Err(e);
        }
        Err(e)
    } else {
        Ok(r as i64)
    }
}

pub fn notif_recv(fd: i32, req: &mut SeccompNotif) -> io::Result<()> {
    let r = unsafe {
        libc::ioctl(
            fd,
            SECCOMP_IOCTL_NOTIF_RECV,
            req as *mut SeccompNotif as *mut libc::c_void,
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn notif_send(
    fd: i32,
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
) -> io::Result<()> {
    let mut resp = SeccompNotifResp { id, val, error, flags };
    let r = unsafe {
        libc::ioctl(
            fd,
            SECCOMP_IOCTL_NOTIF_SEND,
            &mut resp as *mut SeccompNotifResp as *mut libc::c_void,
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn notif_id_valid(fd: i32, id: u64) -> bool {
    let mut v = id;
    let r = unsafe {
        libc::ioctl(
            fd,
            SECCOMP_IOCTL_NOTIF_ID_VALID,
            &mut v as *mut u64 as *mut libc::c_void,
        )
    };
    r == 0
}

pub fn notif_addfd(fd: i32, id: u64, srcfd: i32, newfd: i32) -> io::Result<()> {
    let mut add = SeccompNotifAddfd {
        id,
        flags: SECCOMP_ADDFD_FLAG_SETFD,
        srcfd: srcfd as u32,
        newfd: newfd as u32,
        newfd_flags: 0,
    };
    let r = unsafe {
        libc::ioctl(
            fd,
            SECCOMP_IOCTL_NOTIF_ADDFD,
            &mut add as *mut SeccompNotifAddfd as *mut libc::c_void,
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn open_path(path: &str, flags: libc::c_int) -> io::Result<i32> {
    let c = cstr(path);
    let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

pub fn close_fd(fd: i32) {
    unsafe {
        libc::close(fd);
    }
}

pub fn read_file_string(path: &str) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut s = String::new();
    use std::io::Read;
    f.read_to_string(&mut s).ok()?;
    Some(s)
}

pub fn cstring_from_os(s: &OsStr) -> CString {
    CString::new(s.as_bytes()).unwrap_or_else(|_| CString::new("").unwrap())
}

pub fn readlink_to_string(path: &str) -> Option<String> {
    let c = cstr(path);
    let mut buf = [0u8; 4096];
    let n = unsafe { libc::readlink(c.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if n <= 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

pub fn make_sockaddr_un(path: &[u8]) -> Option<(libc::sockaddr_un, libc::socklen_t)> {
    if path.is_empty() || path.len() >= 108 || path.contains(&0) {
        return None;
    }
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (i, b) in path.iter().enumerate() {
        addr.sun_path[i] = *b as libc::c_char;
    }
    let len = (2 + path.len() + 1) as libc::socklen_t;
    Some((addr, len))
}

pub fn unix_socket(sock_type: i32, cloexec: bool) -> io::Result<i32> {
    let ty = sock_type | if cloexec { libc::SOCK_CLOEXEC } else { 0 };
    let fd = unsafe { libc::socket(libc::AF_UNIX, ty, 0) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

pub fn connect_unix_path(path: &[u8], sock_type: i32, cloexec: bool) -> io::Result<i32> {
    let (addr, len) = make_sockaddr_un(path).ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    let fd = unix_socket(sock_type, cloexec)?;
    let r = unsafe { libc::connect(fd, &addr as *const _ as *const libc::sockaddr, len) };
    if r < 0 {
        let e = io::Error::last_os_error();
        close_fd(fd);
        return Err(e);
    }
    Ok(fd)
}

pub fn send_bytes(fd: i32, data: &[u8], flags: i32) -> isize {
    unsafe { libc::send(fd, data.as_ptr() as *const libc::c_void, data.len(), flags) }
}

pub fn write_all(fd: i32, data: &[u8]) -> io::Result<()> {
    let mut off = 0usize;
    while off < data.len() {
        let n = unsafe {
            libc::write(fd, data[off..].as_ptr() as *const libc::c_void, data.len() - off)
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(io::Error::from_raw_os_error(libc::EPIPE));
        }
        off += n as usize;
    }
    Ok(())
}

pub fn read_one(fd: i32) -> io::Result<u8> {
    let mut b = [0u8; 1];
    loop {
        let n = unsafe { libc::read(fd, b.as_mut_ptr() as *mut libc::c_void, 1) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(io::Error::from_raw_os_error(libc::EPIPE));
        }
        return Ok(b[0]);
    }
}

// Per-architecture syscall numbers used by filters and the supervisor.
#[cfg(target_arch = "x86_64")]
pub mod arch {
    pub const AUDIT_ARCH: u32 = 0xc000_003e;
    pub const HAS_X32: bool = true;
    pub const SOCKET: i32 = 41;
    pub const CONNECT: i32 = 42;
    pub const CSPRNG: i32 = 318;
    pub const OPEN: i32 = 2;
    pub const CREAT: i32 = 85;
    pub const UNLINK: i32 = 87;
    pub const RMDIR: i32 = 84;
    pub const RENAME: i32 = 82;
    pub const LINK: i32 = 86;
    pub const SYMLINK: i32 = 88;
    pub const MKDIR: i32 = 83;
    pub const MKNOD: i32 = 133;
    pub const TRUNCATE: i32 = 76;
    pub const CHMOD: i32 = 90;
    pub const CHOWN: i32 = 92;
    pub const LCHOWN: i32 = 94;
    pub const UTIME: i32 = 132;
    pub const UTIMES: i32 = 235;
    pub const OPENAT: i32 = 257;
    pub const MKDIRAT: i32 = 258;
    pub const MKNODAT: i32 = 259;
    pub const FCHOWNAT: i32 = 260;
    pub const UNLINKAT: i32 = 263;
    pub const RENAMEAT: i32 = 264;
    pub const LINKAT: i32 = 265;
    pub const SYMLINKAT: i32 = 266;
    pub const FCHMODAT: i32 = 268;
    pub const UNSHARE: i32 = 272;
    pub const UTIMENSAT: i32 = 280;
    pub const SETNS: i32 = 308;
    pub const RENAMEAT2: i32 = 316;
    pub const CLONE: i32 = 56;
    pub const PIVOT_ROOT: i32 = 155;
    pub const MOUNT: i32 = 165;
    pub const UMOUNT2: i32 = 166;
    pub const IO_URING_SETUP: i32 = 425;
    pub const IO_URING_ENTER: i32 = 426;
    pub const IO_URING_REGISTER: i32 = 427;
    pub const OPEN_TREE: i32 = 428;
    pub const MOVE_MOUNT: i32 = 429;
    pub const FSOPEN: i32 = 430;
    pub const FSCONFIG: i32 = 431;
    pub const FSMOUNT: i32 = 432;
    pub const FSPICK: i32 = 433;
    pub const CLONE3: i32 = 435;
    pub const OPENAT2: i32 = 437;
    pub const MOUNT_SETATTR: i32 = 442;
    pub const FCHMODAT2: i32 = 452;
    pub const OPEN_TREE_ATTR: i32 = 467;
    pub const LEGACY_OBSERVE: bool = true;
}

#[cfg(target_arch = "aarch64")]
pub mod arch {
    pub const AUDIT_ARCH: u32 = 0xc000_00b7;
    pub const HAS_X32: bool = false;
    pub const SOCKET: i32 = 198;
    pub const CONNECT: i32 = 203;
    pub const CSPRNG: i32 = 278;
    pub const OPEN: i32 = -1;
    pub const CREAT: i32 = -1;
    pub const UNLINK: i32 = -1;
    pub const RMDIR: i32 = -1;
    pub const RENAME: i32 = -1;
    pub const LINK: i32 = -1;
    pub const SYMLINK: i32 = -1;
    pub const MKDIR: i32 = -1;
    pub const MKNOD: i32 = -1;
    pub const TRUNCATE: i32 = -1;
    pub const CHMOD: i32 = -1;
    pub const CHOWN: i32 = -1;
    pub const LCHOWN: i32 = -1;
    pub const UTIME: i32 = -1;
    pub const UTIMES: i32 = -1;
    pub const OPENAT: i32 = 56;
    pub const MKDIRAT: i32 = 34;
    pub const MKNODAT: i32 = 33;
    pub const FCHOWNAT: i32 = 54;
    pub const UNLINKAT: i32 = 35;
    pub const RENAMEAT: i32 = 38;
    pub const LINKAT: i32 = 37;
    pub const SYMLINKAT: i32 = 36;
    pub const FCHMODAT: i32 = 53;
    pub const UNSHARE: i32 = 97;
    pub const UTIMENSAT: i32 = 88;
    pub const SETNS: i32 = 268;
    pub const RENAMEAT2: i32 = 276;
    pub const CLONE: i32 = 220;
    pub const PIVOT_ROOT: i32 = 41;
    pub const MOUNT: i32 = 40;
    pub const UMOUNT2: i32 = 39;
    pub const IO_URING_SETUP: i32 = 425;
    pub const IO_URING_ENTER: i32 = 426;
    pub const IO_URING_REGISTER: i32 = 427;
    pub const OPEN_TREE: i32 = 428;
    pub const MOVE_MOUNT: i32 = 429;
    pub const FSOPEN: i32 = 430;
    pub const FSCONFIG: i32 = 431;
    pub const FSMOUNT: i32 = 432;
    pub const FSPICK: i32 = 433;
    pub const CLONE3: i32 = 435;
    pub const OPENAT2: i32 = 437;
    pub const MOUNT_SETATTR: i32 = 442;
    pub const FCHMODAT2: i32 = 452;
    pub const OPEN_TREE_ATTR: i32 = 467;
    pub const LEGACY_OBSERVE: bool = false;
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("pi-sock-broker supports x86_64 and aarch64 Linux only");
