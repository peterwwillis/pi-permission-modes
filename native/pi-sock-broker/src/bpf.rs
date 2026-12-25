//! Seccomp BPF programs, built at runtime with a small label assembler.

use crate::observe;
use crate::sys::{arch, SockFilter};

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_ALU: u16 = 0x04;
const BPF_AND: u16 = 0x50;
const BPF_RET: u16 = 0x06;
const BPF_K: u16 = 0x00;

const LD_W_ABS: u16 = BPF_LD | BPF_W | BPF_ABS;
const JMP_JEQ_K: u16 = BPF_JMP | BPF_JEQ | BPF_K;
const JMP_JGE_K: u16 = BPF_JMP | BPF_JGE | BPF_K;
const ALU_AND_K: u16 = BPF_ALU | BPF_AND | BPF_K;
const RET_K: u16 = BPF_RET | BPF_K;

const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARGS: u32 = 16;

const AF_UNIX: u32 = 1;
const AF_VSOCK: u32 = 40;
const OBS_WRITE_MASK: u32 = 0x643; // O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND

const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;

const CLONE_NEWNS: u32 = 0x0002_0000;
const CLONE_NEWUSER: u32 = 0x1000_0000;
const UNSHARE_EMPTY_MNTNS: u32 = 0x0010_0000;

struct Builder {
    ins: Vec<SockFilter>,
    labels: std::collections::HashMap<String, usize>,
    fixups: Vec<(usize, bool, String)>,
    seq: usize,
}

impl Builder {
    fn new() -> Self {
        Self {
            ins: Vec::new(),
            labels: std::collections::HashMap::new(),
            fixups: Vec::new(),
            seq: 0,
        }
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.ins.len());
    }

    fn fresh(&mut self, base: &str) -> String {
        self.seq += 1;
        format!("{base}_{}", self.seq)
    }

    fn stmt(&mut self, code: u16, k: u32) {
        self.ins.push(SockFilter { code, jt: 0, jf: 0, k });
    }

    fn jump(&mut self, code: u16, k: u32, jt: Option<&str>, jf: Option<&str>) {
        let idx = self.ins.len();
        self.ins.push(SockFilter { code, jt: 0, jf: 0, k });
        if let Some(t) = jt {
            self.fixups.push((idx, true, t.to_string()));
        }
        if let Some(f) = jf {
            self.fixups.push((idx, false, f.to_string()));
        }
    }

    fn finish(mut self) -> Vec<SockFilter> {
        let labels = self.labels;
        for (idx, is_jt, target) in self.fixups {
            let tidx = *labels
                .get(&target)
                .unwrap_or_else(|| panic!("bpf label {target} missing"));
            let delta = tidx as i32 - idx as i32 - 1;
            assert!(
                (0..=255).contains(&delta),
                "bpf jump out of range: {target} delta {delta}"
            );
            if is_jt {
                self.ins[idx].jt = delta as u8;
            } else {
                self.ins[idx].jf = delta as u8;
            }
        }
        assert!(self.ins.len() <= 4096, "seccomp program too long");
        self.ins
    }

    fn prologue(&mut self) {
        self.stmt(LD_W_ABS, OFF_ARCH);
        self.jump(JMP_JEQ_K, arch::AUDIT_ARCH, None, Some("ret_kill"));
        self.stmt(LD_W_ABS, OFF_NR);
        if arch::HAS_X32 {
            self.jump(JMP_JGE_K, 0x4000_0000, Some("ret_kill"), None);
        }
    }

    fn epilogue(&mut self) {
        self.label("ret_allow");
        self.stmt(RET_K, SECCOMP_RET_ALLOW);
        self.label("ret_notify");
        self.stmt(RET_K, SECCOMP_RET_USER_NOTIF);
        self.label("ret_eperm");
        self.stmt(RET_K, SECCOMP_RET_ERRNO | libc::EPERM as u32);
        self.label("ret_enosys");
        self.stmt(RET_K, SECCOMP_RET_ERRNO | libc::ENOSYS as u32);
        self.label("ret_kill");
        self.stmt(RET_K, SECCOMP_RET_KILL_PROCESS);
    }

    fn syscall_action(&mut self, nr: i32, action: &str) {
        if nr < 0 {
            return;
        }
        let next = self.fresh("next");
        self.stmt(LD_W_ABS, OFF_NR);
        self.jump(JMP_JEQ_K, nr as u32, Some(action), Some(&next));
        self.label(&next);
    }

    fn gated_action(&mut self, nr: i32, flags_arg: i8, mask: u32, action: &str) {
        if nr < 0 || flags_arg < 0 {
            return;
        }
        let next = self.fresh("next");
        let body = self.fresh("body");
        self.stmt(LD_W_ABS, OFF_NR);
        self.jump(JMP_JEQ_K, nr as u32, Some(&body), Some(&next));
        self.label(&body);
        self.stmt(LD_W_ABS, OFF_ARGS + 8 * flags_arg as u32);
        self.stmt(ALU_AND_K, mask);
        self.jump(JMP_JEQ_K, 0, Some(&next), Some(action));
        self.label(&next);
    }

    fn arg0_masked_action(&mut self, nr: i32, mask: u32, action: &str) {
        if nr < 0 {
            return;
        }
        let next = self.fresh("next");
        let body = self.fresh("body");
        self.stmt(LD_W_ABS, OFF_NR);
        self.jump(JMP_JEQ_K, nr as u32, Some(&body), Some(&next));
        self.label(&body);
        self.stmt(LD_W_ABS, OFF_ARGS);
        self.stmt(ALU_AND_K, mask);
        self.jump(JMP_JEQ_K, 0, Some(&next), Some(action));
        self.label(&next);
    }
}

pub fn namespace_filter() -> Vec<SockFilter> {
    let mut b = Builder::new();
    b.prologue();
    b.arg0_masked_action(
        arch::UNSHARE,
        CLONE_NEWUSER | CLONE_NEWNS | UNSHARE_EMPTY_MNTNS,
        "ret_eperm",
    );
    b.arg0_masked_action(arch::CLONE, CLONE_NEWUSER | CLONE_NEWNS, "ret_eperm");
    for nr in [
        arch::SETNS,
        arch::MOUNT,
        arch::UMOUNT2,
        arch::PIVOT_ROOT,
        arch::OPEN_TREE,
        arch::MOVE_MOUNT,
        arch::FSOPEN,
        arch::FSCONFIG,
        arch::FSMOUNT,
        arch::FSPICK,
        arch::MOUNT_SETATTR,
        arch::OPEN_TREE_ATTR,
    ] {
        b.syscall_action(nr, "ret_eperm");
    }
    b.syscall_action(arch::CLONE3, "ret_enosys");
    b.epilogue();
    b.finish()
}

pub fn stock_unix_filter() -> Vec<SockFilter> {
    let mut b = Builder::new();
    b.prologue();
    {
        let next = b.fresh("sock_next");
        let check = b.fresh("sock_check");
        b.stmt(LD_W_ABS, OFF_NR);
        b.jump(JMP_JEQ_K, arch::SOCKET as u32, Some(&check), Some(&next));
        b.label(&check);
        b.stmt(LD_W_ABS, OFF_ARGS);
        b.jump(JMP_JEQ_K, AF_UNIX, Some("ret_eperm"), None);
        b.jump(JMP_JEQ_K, AF_VSOCK, Some("ret_eperm"), Some(&next));
        b.label(&next);
    }
    for nr in [arch::IO_URING_SETUP, arch::IO_URING_ENTER, arch::IO_URING_REGISTER] {
        b.syscall_action(nr, "ret_eperm");
    }
    b.epilogue();
    b.finish()
}

pub fn broker_unix_filter() -> Vec<SockFilter> {
    let mut b = Builder::new();
    b.prologue();
    {
        let next = b.fresh("sock_next");
        let check = b.fresh("sock_check");
        let dgram = b.fresh("sock_dgram");
        b.stmt(LD_W_ABS, OFF_NR);
        b.jump(JMP_JEQ_K, arch::SOCKET as u32, Some(&check), Some(&next));
        b.label(&check);
        b.stmt(LD_W_ABS, OFF_ARGS);
        b.jump(JMP_JEQ_K, AF_VSOCK, Some("ret_eperm"), None);
        b.jump(JMP_JEQ_K, AF_UNIX, Some(&dgram), Some(&next));
        b.label(&dgram);
        b.stmt(LD_W_ABS, OFF_ARGS + 8);
        b.stmt(ALU_AND_K, 0xf);
        b.jump(JMP_JEQ_K, 2, Some("ret_eperm"), Some(&next));
        b.label(&next);
    }
    for nr in [arch::IO_URING_SETUP, arch::IO_URING_ENTER, arch::IO_URING_REGISTER] {
        b.syscall_action(nr, "ret_eperm");
    }
    b.epilogue();
    b.finish()
}

/// The one listenable filter: connect (broker) and/or the passive write
/// observer. The kernel allows only one NEW_LISTENER filter per process.
pub fn listen_filter(trap_connect: bool, trap_observe: bool) -> Vec<SockFilter> {
    let mut b = Builder::new();
    b.prologue();
    if trap_observe {
        for call in observe::calls() {
            if call.flags_arg < 0 {
                b.syscall_action(call.nr, "ret_notify");
            } else {
                b.gated_action(call.nr, call.flags_arg, OBS_WRITE_MASK, "ret_notify");
            }
        }
    }
    if trap_connect {
        b.syscall_action(arch::CONNECT, "ret_notify");
    }
    b.epilogue();
    b.finish()
}
