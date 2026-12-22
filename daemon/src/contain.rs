//! Starting child processes so that they outlive neither airlockd nor the brake.
//!
//! On Linux a child is first this same binary, re-executed as a small launcher. It
//! gives up capabilities, asks the kernel to kill it when airlockd dies, and waits.
//! airlockd moves it into its own cgroup, registers it with the brake, and only
//! then releases it to become the real program. The usual alternative, a `pre_exec`
//! hook, needs `unsafe`, and could not wait for the registration.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use tokio::process::{Child, Command};

use crate::brake::{Brake, Registration};
use crate::error::{Error, Result};

pub struct Launch<'a> {
    pub program: &'a Path,
    pub args: &'a [String],
    /// The complete environment.
    pub env: BTreeMap<OsString, OsString>,
    pub cwd: Option<&'a Path>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// Without it the program reads end-of-file.
    pub keep_stdin: bool,
}

impl Launch<'_> {
    fn configure(&self, command: &mut Command) {
        command
            .env_clear()
            .envs(&self.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        if let Some(cwd) = self.cwd {
            command.current_dir(cwd);
        }
        if let Some(gid) = self.gid {
            command.gid(gid);
        }
        if let Some(uid) = self.uid {
            command.uid(uid);
        }
    }

    fn failed(&self, error: std::io::Error) -> Error {
        Error::io(&format!("cannot start {}", self.program.display()), error)
    }
}

/// Starts a program in its own process group, registered with the brake.
#[cfg(not(target_os = "linux"))]
pub fn launch(brake: &Arc<Brake>, launch: &Launch) -> Result<(Child, Registration)> {
    let mut command = Command::new(launch.program);
    command.args(launch.args);
    launch.configure(&mut command);
    let mut child = command.spawn().map_err(|error| launch.failed(error))?;
    let registration = brake.register_group(child.id().unwrap_or(0), None)?;
    if !launch.keep_stdin {
        drop(child.stdin.take());
    }
    Ok((child, registration))
}

/// Never constructed: only Linux has cgroups.
#[cfg(not(target_os = "linux"))]
pub struct Cgroup(std::convert::Infallible);

#[cfg(not(target_os = "linux"))]
impl Cgroup {
    pub fn open(_state_dir: &Path) -> std::result::Result<Self, String> {
        Err("this platform has no cgroups".into())
    }

    pub fn kill(&self, _leaf: &Path) -> bool {
        match self.0 {}
    }

    pub fn retire(&self, _leaf: PathBuf) {
        match self.0 {}
    }

    pub fn close(&self) {
        match self.0 {}
    }
}

#[cfg(target_os = "linux")]
pub use linux::{become_program, launch, use_launcher, Cgroup, LAUNCHER_ARG};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{mpsc, Mutex, OnceLock};
    use std::time::Duration;

    use rustix::io::{retry_on_intr, Errno};
    use rustix::process::{test_kill_process, Pid, Signal};
    use rustix::thread::{CapabilitySet, CapabilitySets};

    use crate::canonical::sha256_hex;
    use crate::error::lock;
    use crate::state::effective_uid;

    /// First argument that turns this binary into the launcher.
    pub const LAUNCHER_ARG: &str = "__launch";

    const OTHER_USER: &str = "other-user";

    static LAUNCHER: OnceLock<PathBuf> = OnceLock::new();

    /// Names the airlockd binary, for a process that embeds this library.
    pub fn use_launcher(path: impl Into<PathBuf>) {
        let _ = LAUNCHER.set(path.into());
    }

    /// The launcher's whole life. Runs as the child's final user.
    pub fn become_program(mut args: impl Iterator<Item = OsString>) -> ExitCode {
        let (Some(user), Some(program)) = (args.next(), args.next()) else {
            return ExitCode::from(2);
        };
        let other_user = user == OTHER_USER;
        let prepare = || -> rustix::io::Result<bool> {
            // Another user's process must not keep airlockd's groups. Only root's children
            // have already lost them.
            if other_user && !rustix::process::getgroups()?.is_empty() {
                rustix::thread::set_thread_groups(&[])?;
            }
            // A non-root airlockd that may change users holds CAP_SETUID, and changing
            // from one ordinary user to another keeps it. Left in place, the program
            // could turn itself back into airlockd. Root's children need no help here:
            // leaving UID 0 clears everything.
            if effective_uid() != 0 {
                rustix::thread::set_capabilities(
                    None,
                    CapabilitySets {
                        effective: CapabilitySet::empty(),
                        permitted: CapabilitySet::empty(),
                        inheritable: CapabilitySet::empty(),
                    },
                )?;
            }
            // Set here because changing user clears it.
            rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
            // Exactly one byte, so nothing meant for the program is swallowed. End of
            // file means airlockd refused or died, perhaps before the line above.
            let mut go = [0u8; 1];
            let read = retry_on_intr(|| rustix::io::read(rustix::stdio::stdin(), &mut go))?;
            Ok(read == 1)
        };
        match prepare() {
            Ok(true) => {}
            Ok(false) => return ExitCode::FAILURE,
            Err(error) => {
                eprintln!("airlockd launcher: {error}");
                return ExitCode::FAILURE;
            }
        }
        let error = std::process::Command::new(&program).args(args).exec();
        eprintln!("airlockd launcher: cannot start {program:?}: {error}");
        ExitCode::from(127)
    }

    type Job = Box<dyn FnOnce() + Send>;

    /// Runs `work` on a thread that lasts as long as the process. The kernel sends
    /// the parent-death signal when the *thread* that started the child exits, and
    /// a runtime is free to retire its threads.
    fn on_lasting_thread<T: Send + 'static>(
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T> {
        static JOBS: OnceLock<Option<mpsc::Sender<Job>>> = OnceLock::new();
        let gone = || Error::new("SPAWN_FAILED", "the launcher thread is not running");
        let jobs = JOBS
            .get_or_init(|| {
                let (sender, jobs) = mpsc::channel::<Job>();
                std::thread::Builder::new()
                    .name("launcher".into())
                    .spawn(move || jobs.into_iter().for_each(|job| job()))
                    .ok()
                    .map(|_| sender)
            })
            .as_ref()
            .ok_or_else(gone)?;
        let (reply, answer) = mpsc::sync_channel(1);
        jobs.send(Box::new(move || {
            let _ = reply.send(work());
        }))
        .map_err(|_| gone())?;
        answer.recv().map_err(|_| gone())
    }

    /// Starts a program in its own process group and, where possible, its own
    /// cgroup. It is registered with the brake before its first instruction.
    pub fn launch(brake: &Arc<Brake>, launch: &Launch) -> Result<(Child, Registration)> {
        // The kernel resolves this even if the file was replaced or cannot be reached
        // by the child's user.
        let launcher = LAUNCHER
            .get()
            .map_or(Path::new("/proc/self/exe"), PathBuf::as_path);
        let mut command = Command::new(launcher);
        command
            .arg(LAUNCHER_ARG)
            .arg(if launch.uid.is_some_and(|uid| uid != effective_uid()) {
                OTHER_USER
            } else {
                "same-user"
            })
            .arg(launch.program)
            .args(launch.args);
        launch.configure(&mut command);
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|error| Error::new("SPAWN_FAILED", error.to_string()))?;
        let mut child = on_lasting_thread(move || {
            let _runtime = runtime.enter();
            command.spawn()
        })?
        .map_err(|error| launch.failed(error))?;

        // Every early return drops `child`: its standard input closes and the waiting
        // launcher exits without starting anything.
        let id = child.id().unwrap_or(0);
        let leaf = match brake.cgroup() {
            Some(cgroup) => Some(cgroup.enclose(id)?),
            None => {
                let pid = i32::try_from(id).ok().and_then(Pid::from_raw);
                if pid.is_none_or(|pid| test_kill_process(pid) == Err(Errno::PERM)) {
                    crate::fail!(
                        "SPAWN_FAILED",
                        "the brake could not stop {}: airlockd may not signal its user; \
                         grant CAP_KILL or delegate a cgroup",
                        launch.program.display()
                    );
                }
                None
            }
        };
        let registration = brake.register_group(id, leaf)?;
        let released = child
            .stdin
            .as_ref()
            .is_some_and(|stdin| retry_on_intr(|| rustix::io::write(stdin, b"\n")) == Ok(1));
        if !released {
            crate::fail!("SPAWN_FAILED", "the launcher exited early");
        }
        if !launch.keep_stdin {
            drop(child.stdin.take());
        }
        Ok((child, registration))
    }

    /// A cgroup v2 subtree holding one leaf per child. A process cannot leave it with
    /// `setsid` or a double fork, and one write kills everything inside.
    pub struct Cgroup {
        root: PathBuf,
        next: AtomicU64,
        /// Killed leaves, removable once the kernel has finished with them.
        retired: Mutex<Vec<PathBuf>>,
    }

    impl Cgroup {
        /// The error says why cgroups cannot be used here.
        pub fn open(state_dir: &Path) -> std::result::Result<Self, String> {
            let read = |path: &str| fs::read_to_string(path).map_err(|e| format!("{path}: {e}"));
            let base = own_cgroup(&read("/proc/self/cgroup")?, &read("/proc/self/mountinfo")?)
                .ok_or("no cgroup v2 mount covers this process")?;
            // Moving a process needs this file, in the common ancestor, to be writable.
            let procs = base.join("cgroup.procs");
            OpenOptions::new()
                .write(true)
                .open(&procs)
                .map_err(|error| format!("{} is not delegated: {error}", procs.display()))?;
            // The state directory has one owner at a time, so a subtree of this name
            // is what an earlier airlockd left behind.
            let name = sha256_hex(state_dir.as_os_str().as_encoded_bytes());
            let root = base.join(format!("airlockd-{}", name.get(..16).unwrap_or("0")));
            if root.exists() {
                let owner = fs::symlink_metadata(&root).map(|meta| meta.uid());
                if owner.ok() != Some(effective_uid()) {
                    return Err(format!("{} belongs to another user", root.display()));
                }
                let _ = write_control(&root.join("cgroup.kill"), "1");
                remove_tree(&root);
            }
            fs::create_dir(&root).map_err(|error| format!("{}: {error}", root.display()))?;
            if !root.join("cgroup.kill").exists() {
                let _ = fs::remove_dir(&root);
                return Err("the kernel has no cgroup.kill (Linux 5.14 added it)".into());
            }
            Ok(Self {
                root,
                next: AtomicU64::new(0),
                retired: Mutex::default(),
            })
        }

        /// Moves a waiting launcher into a new leaf.
        fn enclose(&self, pid: u32) -> Result<PathBuf> {
            self.sweep();
            let number = self.next.fetch_add(1, Ordering::SeqCst);
            let leaf = self.root.join(number.to_string());
            fs::create_dir(&leaf)
                .and_then(|()| write_control(&leaf.join("cgroup.procs"), &pid.to_string()))
                .map_err(|error| {
                    let _ = fs::remove_dir(&leaf);
                    Error::io("cannot move the child into its cgroup", error)
                })?;
            Ok(leaf)
        }

        pub fn kill(&self, leaf: &Path) -> bool {
            write_control(&leaf.join("cgroup.kill"), "1").is_ok()
        }

        pub fn retire(&self, leaf: PathBuf) {
            lock(&self.retired).push(leaf);
            self.sweep();
        }

        /// Removes the leaves that are empty by now; the rest are tried again later.
        fn sweep(&self) -> bool {
            let mut retired = lock(&self.retired);
            retired.retain(|leaf| fs::remove_dir(leaf).is_err() && leaf.exists());
            retired.is_empty()
        }

        /// Tidies up on a normal exit. Whatever remains is removed at the next start.
        pub fn close(&self) {
            for _ in 0..20 {
                if self.sweep() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let _ = fs::remove_dir(&self.root);
        }
    }

    fn write_control(path: &Path, text: &str) -> std::io::Result<()> {
        OpenOptions::new()
            .write(true)
            .open(path)?
            .write_all(text.as_bytes())
    }

    /// Killed processes take a moment to leave.
    fn remove_tree(root: &Path) {
        for _ in 0..100 {
            for entry in fs::read_dir(root).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    let _ = fs::remove_dir(entry.path());
                }
            }
            if fs::remove_dir(root).is_ok() || !root.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Where this process's cgroup v2 directory is mounted.
    fn own_cgroup(cgroup: &str, mountinfo: &str) -> Option<PathBuf> {
        let path = Path::new(cgroup.lines().find_map(|line| line.strip_prefix("0::"))?);
        if path.components().any(|part| part.as_os_str() == "..") {
            return None;
        }
        mountinfo.lines().find_map(|line| {
            let (mount, kind) = line.split_once(" - ")?;
            if !kind.starts_with("cgroup2 ") {
                return None;
            }
            let mut fields = mount.split(' ').skip(3);
            let (root, point) = (fields.next()?, fields.next()?);
            Some(Path::new(point).join(path.strip_prefix(root).ok()?))
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_cgroup_directory_is_found_through_the_mount_table() {
            let unified = "24 1 0:22 / /sys rw - sysfs sysfs rw\n\
                           30 24 0:26 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw\n";
            let find = |cgroup, mounts| own_cgroup(cgroup, mounts);
            assert_eq!(
                find("0::/system.slice/a.service\n", unified),
                Some("/sys/fs/cgroup/system.slice/a.service".into())
            );
            let hybrid = "31 24 0:27 / /sys/fs/cgroup/unified rw - cgroup2 cgroup2 rw\n";
            assert_eq!(
                find("4:memory:/x\n0::/y\n", hybrid),
                Some("/sys/fs/cgroup/unified/y".into())
            );
            let bound = "31 24 0:27 /pod /sys/fs/cgroup ro - cgroup2 cgroup2 rw\n";
            assert_eq!(find("0::/pod/a\n", bound), Some("/sys/fs/cgroup/a".into()));
            assert_eq!(find("0::/elsewhere\n", bound), None);
            assert_eq!(find("0::/../outside\n", unified), None);
            assert_eq!(find("4:memory:/x\n", unified), None);
        }
    }
}
