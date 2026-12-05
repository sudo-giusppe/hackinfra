use crate::job::Sandbox;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{CStr, CString},
    fs, io,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

pub const NOFILE: u64 = 1024;
pub const FSIZE_BYTES: u64 = 64 * 1024 * 1024;
pub const CORE_BYTES: u64 = 0;
pub const VCPUS: u32 = 1;
pub const MEM_MIB: u64 = 128;

const NUL: &CStr = c"";

/// Device nodes Firecracker needs. They are bind-mounted from the host because
/// an unprivileged user namespace cannot call mknod (CAP_MKNOD is checked
/// against the initial user namespace).
const DEVICES: &[(&str, &str)] = &[
    ("/dev/kvm", "dev/kvm"),
    ("/dev/net/tun", "dev/net/tun"),
    ("/dev/null", "dev/null"),
    ("/dev/urandom", "dev/urandom"),
    ("/dev/random", "dev/random"),
];

/// Files copied or bound into the jail root.
const KERNEL: &str = "kernel";
const ROOTFS: &str = "rootfs.ext4";
const EVIDENCE: &str = "evidence.img";
const FIRECRACKER: &str = "firecracker";
const RUN: &str = "run";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmMeta {
    pub id: String,
    pub pid: u32,
    pub start_ticks: u64,
    pub holder_pid: u32,
    pub holder_start_ticks: u64,
    pub idx: u32,
    pub started_at_ms: u64,
    pub cgroup: Option<String>,
}

pub struct JailSpec<'a> {
    pub id: &'a str,
    pub work: &'a Path,
    pub fc_bin: &'a Path,
    pub kernel: &'a Path,
    pub rootfs: &'a Path,
    pub evidence: Option<&'a Path>,
}

struct Mount {
    source: CString,
    target: CString,
    read_only: bool,
}

/// An unprivileged jail: new mount namespace, private root via pivot_root, only
/// the Firecracker binary, guest images and required devices visible.
pub struct Jail {
    run: PathBuf,
    mounts: Arc<Vec<Mount>>,
    root_c: CString,
    sandbox: Sandbox,
}

impl Jail {
    pub fn prepare(spec: JailSpec<'_>) -> Result<Self> {
        let base = spec.work.join("jail");
        let root = base.join("root");
        let run = spec.work.join(RUN);
        fs::create_dir_all(root.join("dev/net"))
            .with_context(|| format!("create jail devices in {}", root.display()))?;
        fs::create_dir_all(root.join(RUN))?;
        fs::create_dir_all(root.join("old_root"))?;
        fs::create_dir_all(&run)?;

        for (_, target) in DEVICES {
            touch(&root.join(target))?;
        }
        touch(&root.join(KERNEL))?;
        touch(&root.join(ROOTFS))?;

        let mut mounts = Vec::with_capacity(DEVICES.len() + 5);
        for (source, target) in DEVICES {
            mounts.push(Mount {
                source: cstring(Path::new(source))?,
                target: cstring(&root.join(target))?,
                read_only: false,
            });
        }
        mounts.push(Mount {
            source: cstring(spec.kernel)?,
            target: cstring(&root.join(KERNEL))?,
            read_only: true,
        });
        mounts.push(Mount {
            source: cstring(spec.rootfs)?,
            target: cstring(&root.join(ROOTFS))?,
            read_only: true,
        });
        if let Some(evidence) = spec.evidence {
            touch(&root.join(EVIDENCE))?;
            mounts.push(Mount {
                source: cstring(evidence)?,
                target: cstring(&root.join(EVIDENCE))?,
                read_only: false,
            });
        }
        mounts.push(Mount {
            source: cstring(&run)?,
            target: cstring(&root.join(RUN))?,
            read_only: false,
        });

        // Copy instead of hard-linking so two VMs never share executable
        // memory with each other or with the artifact on the host.
        let binary = root.join(FIRECRACKER);
        fs::copy(spec.fc_bin, &binary)
            .with_context(|| format!("copy {} into jail", spec.fc_bin.display()))?;
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755))?;

        Ok(Self {
            root_c: cstring(&root)?,
            sandbox: Sandbox {
                id: spec.id.to_string(),
                jail_root: root.display().to_string(),
                uid: 0,
                gid: 0,
                vcpus: VCPUS,
                mem_mib: MEM_MIB,
                nofile: NOFILE,
                fsize_bytes: FSIZE_BYTES,
                core_bytes: CORE_BYTES,
                cgroup: "pending".into(),
            },
            run,
            mounts: Arc::new(mounts),
        })
    }

    pub fn sandbox(&self) -> Sandbox {
        self.sandbox.clone()
    }

    pub fn set_cgroup(&mut self, status: String) {
        self.sandbox.cgroup = status;
    }

    pub fn host_api(&self) -> PathBuf {
        self.run.join("api.sock")
    }

    pub fn host_vsock(&self) -> PathBuf {
        self.run.join("vsock.sock")
    }

    /// Apply the jail to a command. `netns` is an open fd for the target
    /// network namespace; it is consumed by setns in the child.
    pub fn apply(&self, cmd: &mut Command, netns: i32) {
        let mounts = Arc::clone(&self.mounts);
        let root = self.root_c.clone();
        let fd = netns;
        // SAFETY: the closure only calls async-signal-safe syscalls between
        // fork and exec. All strings were allocated before the fork.
        unsafe {
            cmd.pre_exec(move || enter(&mounts, &root, fd));
        }
    }
}

fn enter(mounts: &[Mount], root: &CStr, netns: i32) -> io::Result<()> {
    if unsafe { libc::setns(netns, libc::CLONE_NEWNET) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Never propagate the jail mounts back to the orchestrator namespace.
    if unsafe {
        libc::mount(
            NUL.as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_SLAVE | libc::MS_REC,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // pivot_root requires the new root to be a mount point.
    if unsafe {
        libc::mount(
            root.as_ptr(),
            root.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REC,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::chdir(root.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for mount in mounts {
        if unsafe {
            libc::mount(
                mount.source.as_ptr(),
                mount.target.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if mount.read_only
            && unsafe {
                libc::mount(
                    std::ptr::null(),
                    mount.target.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                    std::ptr::null(),
                )
            } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    if unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c"old_root".as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::umount2(c"old_root".as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let _ = unsafe { libc::rmdir(c"old_root".as_ptr()) };

    set_limit(libc::RLIMIT_NOFILE, NOFILE)?;
    set_limit(libc::RLIMIT_FSIZE, FSIZE_BYTES)?;
    set_limit(libc::RLIMIT_CORE, CORE_BYTES)?;

    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_limit(resource: libc::__rlimit_resource_t, value: u64) -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: value,
        rlim_max: value,
    };
    if unsafe { libc::setrlimit(resource, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn cstring(path: &Path) -> Result<CString> {
    CString::new(path.to_string_lossy().as_bytes())
        .with_context(|| format!("path contains a NUL: {}", path.display()))
}

fn touch(path: &Path) -> Result<()> {
    fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)
        .with_context(|| format!("create jail entry {}", path.display()))?;
    Ok(())
}

pub fn write_meta(dir: &Path, meta: &VmMeta) -> Result<()> {
    let path = dir.join("vm.json");
    fs::write(&path, serde_json::to_vec_pretty(meta)?)
        .with_context(|| format!("write {}", path.display()))
}

pub fn read_meta(dir: &Path) -> Option<VmMeta> {
    let bytes = fs::read(dir.join("vm.json")).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Start time of a process in clock ticks since boot. Guards against PID reuse.
pub fn start_ticks(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.rsplit_once(')')?.1;
    rest.split_whitespace().nth(19)?.parse().ok()
}

pub fn kill_if_ours(pid: u32, ticks: u64) -> bool {
    if start_ticks(pid) != Some(ticks) {
        return false;
    }
    unsafe { libc::kill(pid as i32, libc::SIGKILL) == 0 }
}

/// Best-effort cgroup v2 limits. Unprivileged deployments usually cannot
/// write to the host hierarchy; that is reported, not fatal.
pub fn apply_cgroup(root: &Path, id: &str, pid: u32) -> String {
    let dir = root.join("hackinfra").join(id);
    match cgroup(&dir, pid) {
        Ok(()) => format!("enforced:{}", dir.display()),
        Err(err) => {
            let _ = fs::remove_dir_all(&dir);
            format!("unavailable:{err}")
        }
    }
}

fn cgroup(dir: &Path, pid: u32) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create cgroup {}", dir.display()))?;
    for (file, value) in [
        ("memory.max", (MEM_MIB * 1024 * 1024).to_string()),
        ("pids.max", "64".to_string()),
        ("cpu.max", "100000 100000".to_string()),
    ] {
        let path = dir.join(file);
        fs::write(&path, value).with_context(|| format!("write {}", path.display()))?;
    }
    let path = dir.join("cgroup.procs");
    fs::write(&path, pid.to_string()).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

pub fn cleanup_cgroup(dir: &str) {
    let _ = fs::remove_dir_all(dir);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_writes_limits() {
        let base = std::env::temp_dir().join(format!("hackinfra-cgroup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("vm");
        cgroup(&dir, std::process::id()).expect("write cgroup limits");

        assert_eq!(
            fs::read_to_string(dir.join("memory.max")).unwrap(),
            (MEM_MIB * 1024 * 1024).to_string()
        );
        assert_eq!(fs::read_to_string(dir.join("pids.max")).unwrap(), "64");
        assert_eq!(
            fs::read_to_string(dir.join("cgroup.procs")).unwrap(),
            std::process::id().to_string()
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn start_ticks_reads_self() {
        assert!(start_ticks(std::process::id()).is_some());
    }

    #[test]
    fn meta_round_trip() {
        let dir = std::env::temp_dir().join(format!("hackinfra-meta-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let meta = VmMeta {
            id: "inv-1".into(),
            pid: 42,
            start_ticks: 7,
            holder_pid: 41,
            holder_start_ticks: 6,
            idx: 3,
            started_at_ms: 1,
            cgroup: None,
        };
        write_meta(&dir, &meta).unwrap();
        let back = read_meta(&dir).unwrap();
        assert_eq!(back.pid, 42);
        assert_eq!(back.idx, 3);
        let _ = fs::remove_dir_all(&dir);
    }
}
