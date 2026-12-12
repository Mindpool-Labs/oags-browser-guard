use crate::Result;
use nix::{
    fcntl::{fcntl, FcntlArg, Flock, FlockArg},
    spawn::*,
    sys::{
        resource::{getrlimit, setrlimit, Resource::RLIMIT_CORE},
        signal::{killpg, Signal},
        wait::waitpid,
    },
    unistd::{geteuid, Pid},
};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, PipeReader, PipeWriter, Read, Seek},
    os::{
        fd::{AsFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
};
use tempfile::TempDir;

const FLAGS: &[&str] = &[
    "--remote-debugging-pipe",
    "--enable-automation",
    "--headless=new",
    "--disable-extensions",
    "--disable-sync",
    "--disable-background-networking",
    "--disable-default-apps",
    "--disable-component-update",
    "--disable-translate",
    "--no-first-run",
    "--mute-audio",
    "--disable-print-preview",
    "--disable-quic",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--proxy-bypass-list=<-loopback>",
    "--disable-crash-reporter",
    "--disable-breakpad",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
];
fn switch_name(arg: &str) -> Option<&str> {
    arg.trim_start_matches('-').split('=').next()
}
pub fn validate(flags: &[&str]) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    if flags.iter().enumerate().any(|(i, &arg)| {
        if i == 0 && Path::new(arg).is_absolute() {
            return false;
        }
        let (key, value) = arg.split_once('=').unwrap_or((arg, ""));
        if !seen.insert(key) {
            return true;
        }
        if FLAGS.contains(&arg)
            || matches!(
                arg,
                "about:blank"
                    | "--variations-seed-version"
                    | "--noerrdialogs"
                    | "--flag-switches-begin"
                    | "--flag-switches-end"
            )
        {
            return false;
        }
        !match key {
            "--user-data-dir" => Path::new(value).is_absolute(),
            "--proxy-server" => value.strip_prefix("http://127.0.0.1:").is_some_and(|port| {
                port.parse::<u16>()
                    .is_ok_and(|n| n != 0 && n.to_string() == port)
            }),
            "--type" | "--field-trial-handle" => !value.is_empty(),
            "--enable-features" => matches!(
                arg,
                "--enable-features=" | "--enable-features=NetworkService"
            ),
            "--disable-features" => {
                arg == "--disable-features="
                    || value.split(',').all(|feature| {
                        matches!(feature, "Translate" | "MediaRouter" | "OptimizationHints")
                    })
            }
            "--variations-seed-version" => arg.contains('='),
            _ => false,
        }
    }) || !FLAGS.iter().all(|required| {
        let key = switch_name(required);
        flags
            .iter()
            .copied()
            .filter(|f| switch_name(f) == key)
            .eq([*required])
    }) {
        return Err("UNSAFE_FLAGS".into());
    }
    Ok(())
}
pub fn startup() -> Result<()> {
    setrlimit(RLIMIT_CORE, 0, 0)?;
    // Before any runtime threads start, discard inherited descriptors. Safe
    // nix fcntl requires AsFd, which cannot be made from arbitrary raw numbers.
    let directory = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let mut inherited = Vec::new();
    for entry in fs::read_dir(directory)? {
        if let Ok(fd) = entry?.file_name().to_string_lossy().parse::<RawFd>() {
            if fd > 2 {
                inherited.push(fd)
            }
        }
    }
    for fd in inherited {
        match nix::unistd::close(fd) {
            Ok(()) | Err(nix::errno::Errno::EBADF) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

struct HighFd(RawFd);
impl HighFd {
    fn new(fd: &impl AsFd) -> Result<Self> {
        Ok(Self(fcntl(fd, FcntlArg::F_DUPFD_CLOEXEC(10))?))
    }
}
impl Drop for HighFd {
    fn drop(&mut self) {
        let _ = nix::unistd::close(self.0);
    }
}
pub fn check(bin: &Path, pin: Option<&str>) -> Result<String> {
    verified(bin, pin).map(|(_, digest, _)| digest)
}
fn verified(bin: &Path, pin: Option<&str>) -> Result<(File, String, bool)> {
    validate(FLAGS)?;
    setrlimit(RLIMIT_CORE, 0, 0)?;
    if getrlimit(RLIMIT_CORE)? != (0, 0) {
        return Err("CORE_LIMIT".into());
    }
    let mut file = File::open(bin)?;
    if !file.metadata()?.is_file() || file.metadata()?.mode() & 0o111 == 0 {
        return Err("BINARY".into());
    }
    let mut magic = [0; 2];
    file.read_exact(&mut magic)?;
    let script = magic == *b"#!";
    if script && pin.is_some() {
        return Err("SCRIPT_LAUNCHER".into());
    }
    file.rewind()?;
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    let digest = format!("{:x}", hash.finalize());
    if pin.is_some_and(|p| p.strip_prefix("sha-256:").unwrap_or(p) != digest) {
        return Err("DIGEST".into());
    }
    Ok((file, digest, script))
}
pub struct Profile {
    dir: TempDir,
    _lock: Flock<File>,
}
impl Profile {
    pub fn new() -> Result<Self> {
        let root = std::env::temp_dir();
        let prefix = format!("oags-{}-", geteuid());
        for item in fs::read_dir(&root)?.flatten() {
            if !item.file_name().as_bytes().starts_with(prefix.as_bytes()) {
                continue;
            }
            let Ok(meta) = item.path().symlink_metadata() else {
                continue;
            };
            if !meta.is_dir() || meta.uid() != geteuid().as_raw() || meta.mode() & 0o777 != 0o700 {
                continue;
            }
            if let Ok(file) = OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(item.path().join(".guard-lock"))
            {
                if let Ok(_lock) = Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                    if item
                        .path()
                        .join("SingletonLock")
                        .symlink_metadata()
                        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
                    {
                        let _ = fs::remove_dir_all(item.path());
                    }
                }
            }
        }
        let dir = tempfile::Builder::new()
            .prefix(&prefix)
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(root)?;
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(dir.path().join(".initializing"))?;
        let lock = Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, e)| e)?;
        fs::rename(
            dir.path().join(".initializing"),
            dir.path().join(".guard-lock"),
        )?;
        Ok(Self { dir, _lock: lock })
    }
    pub fn path(&self) -> &Path {
        self.dir.path()
    }
}
pub struct Browser {
    pid: Pid,
    profile: Profile,
    pub digest: String,
}
impl Browser {
    pub fn profile_path(&self) -> &Path {
        self.profile.path()
    }
}
impl Drop for Browser {
    fn drop(&mut self) {
        let _ = killpg(self.pid, Signal::SIGKILL);
        let _ = waitpid(self.pid, None);
    }
}
pub fn launch(
    bin: &Path,
    pin: Option<&str>,
    port: u16,
) -> Result<(Browser, PipeReader, PipeWriter)> {
    let bin: PathBuf = bin.canonicalize()?;
    let (_executable, digest, _script) = verified(&bin, pin)?;
    #[cfg(target_os = "linux")]
    let executable_fd = HighFd::new(&_executable)?;
    #[cfg(target_os = "linux")]
    let spawn_path = if !_script && Path::new("/proc/self/fd").is_dir() {
        PathBuf::from(format!("/proc/self/fd/{}", executable_fd.0))
    } else {
        bin.clone()
    };
    #[cfg(not(target_os = "linux"))]
    let spawn_path = &bin;
    let profile = Profile::new()?;
    let path = profile.path().to_str().ok_or("PROFILE")?;
    let mut args = vec![CString::new(bin.as_os_str().as_bytes())?];
    for flag in FLAGS {
        args.push(CString::new(*flag)?)
    }
    args.push(CString::new(format!("--user-data-dir={path}"))?);
    args.push(CString::new(format!(
        "--proxy-server=http://127.0.0.1:{port}"
    ))?);
    args.push(CString::new("about:blank")?);
    let env = [
        CString::new(format!("HOME={path}"))?,
        CString::new("PATH=/usr/bin:/bin")?,
        CString::new("LANG=C")?,
    ];
    let (input, writer) = io::pipe()?;
    let (reader, output) = io::pipe()?;
    let input = HighFd::new(&input)?;
    let output = HighFd::new(&output)?;
    let mut actions = PosixSpawnFileActions::init()?;
    actions.add_dup2(input.0, 3)?;
    actions.add_dup2(output.0, 4)?;
    let null = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    let null = HighFd::new(&null)?;
    for fd in 0..=2 {
        actions.add_dup2(null.0, fd)?
    }
    let mut attr = PosixSpawnAttr::init()?;
    attr.set_pgroup(Pid::from_raw(0))?;
    attr.set_flags(PosixSpawnFlags::POSIX_SPAWN_SETPGROUP)?;
    let pid = posix_spawn(spawn_path.as_path(), &actions, &attr, &args, &env)?;
    Ok((
        Browser {
            pid,
            digest,
            profile,
        },
        reader,
        writer,
    ))
}

use oags_browser_core::{
    approval::{ApprovalRequired, BrowserApprovalV1},
    grant::ReadOnlyPolicy,
    method_gate::MethodGate,
    receipt::ReceiptOutcome,
    tools::DenyReason,
    wire::DigestSha256,
};
use oags_browser_transport::{
    cdp_pipe::{CdpPipe, LaunchConfig, Session},
    BrowserTransport, Operator, Result as Decision,
};

pub fn config(port: u16, profile_dir: &Path, proxy_password: String) -> LaunchConfig {
    let expected_proxy = format!("--proxy-server=http://127.0.0.1:{port}");
    let expected_profile = format!("--user-data-dir={}", profile_dir.display());
    LaunchConfig {
        validate: Box::new(move |args| {
            validate(args).is_ok()
                && args
                    .iter()
                    .copied()
                    .filter(|arg| switch_name(arg) == Some("proxy-server"))
                    .eq([expected_proxy.as_str()])
                && args
                    .iter()
                    .copied()
                    .filter(|arg| switch_name(arg) == Some("user-data-dir"))
                    .eq([expected_profile.as_str()])
        }),
        normalize_url: |s| {
            let mut url = url::Url::parse(s).ok()?;
            url.set_fragment(None);
            Some(url.into())
        },
        proxy_password,
        settle: std::time::Duration::from_secs(5),
        probe_websocket: false,
    }
}

// The diagnostic session cannot execute tools, approve mutations or access origins.
struct Probe;
impl Operator for Probe {
    fn approve(&mut self, _: &ApprovalRequired) -> Decision<String> {
        Err(DenyReason::ReadOnly)
    }
    fn checkpoint(&mut self) -> Decision<()> {
        Err(DenyReason::ReadOnly)
    }
    fn record(
        &mut self,
        _: Option<&str>,
        _: ReceiptOutcome,
        _: Option<DenyReason>,
        _: Option<DigestSha256>,
        _: Option<BrowserApprovalV1>,
    ) -> Decision<()> {
        Ok(())
    }
}
pub async fn probe(
    bin: &Path,
    pin: Option<&str>,
    port: u16,
    password: String,
) -> Result<serde_json::Value> {
    let (child, reader, writer) = launch(bin, pin, port)?;
    let mut config = config(port, child.profile_path(), password);
    config.probe_websocket = true;
    let session = Session {
        gate: MethodGate::read_only(ReadOnlyPolicy {
            allowed_origins: vec![],
            allowed_read_path_prefixes: vec![],
        }),
        origins: vec![],
        prefixes: vec![],
        screenshots: None,
        max_snapshot_bytes: 0,
        started: std::time::Instant::now(),
        operator: Box::new(Probe),
    };
    let mut browser = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        CdpPipe::start(reader, writer, session, config),
    )
    .await?
    .map_err(|_| "POSTURE")?;
    browser.shutdown().await.map_err(|_| "SHUTDOWN")?;
    Ok(serde_json::json!({
        "binary_sha256":child.digest,
        "digest_scope":"launcher_executable",
        "digest_pinned":pin.is_some(),
        "core_limit_zero":getrlimit(RLIMIT_CORE)?==(0,0),
        "runtime_flags_verified":browser.checks.runtime_flags_verified,
        "wss_constructor_blocked":browser.checks.wss_constructor_blocked
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_arguments_require_one_exact_proxy_and_safe_flags() {
        let config = config(1234, Path::new("/tmp/profile"), String::new());
        let mut args = FLAGS.to_vec();
        assert!(!(config.validate)(&args));
        args.push("--proxy-server=http://127.0.0.1:1234");
        assert!(!(config.validate)(&args));
        args.push("--user-data-dir=/tmp/other");
        assert!(!(config.validate)(&args));
        args.pop();
        args.push("--user-data-dir=/tmp/profile");
        assert!((config.validate)(&args));
        let mut runtime = vec![
            "/bin/chromium",
            "--type=renderer",
            "--field-trial-handle=1,2",
            "--enable-features=NetworkService",
            "--disable-features=Translate,MediaRouter",
            "--variations-seed-version",
            "--noerrdialogs",
            "--flag-switches-begin",
            "--flag-switches-end",
            "about:blank",
        ];
        runtime.extend_from_slice(&args);
        assert!((config.validate)(&runtime));
        for bad in [
            "--unknown-switch",
            "--enable-features=UnreviewedFeature",
            "--disable-features=Translate,UnreviewedFeature",
            "--disable-features=Translate:parameter/value",
            "--ignore-certificate-errors",
            "--disable-features-extra=Foo",
            "https://example.org",
            "--no-sandbox",
            "--proxy-bypass-list=*",
            "-proxy-bypass-list=*",
            "-host-resolver-rules=MAP * 127.0.0.1",
            "--host-resolver-rules=MAP * 127.0.0.1",
            "--no-proxy-server",
            "--remote-debugging-port=0",
            "--proxy-server=http://127.0.0.1:1234",
            "--proxy-server",
            "--proxy-server=direct://",
        ] {
            args.push(bad);
            assert!(!(config.validate)(&args));
            args.pop();
        }
        let mut wrong_proxy = FLAGS.to_vec();
        wrong_proxy.push("--user-data-dir=/tmp/profile");
        wrong_proxy.push("--proxy-server=http://127.0.0.1:1235");
        assert!(!(config.validate)(&wrong_proxy));
        assert_eq!(
            (config.normalize_url)("https://EXAMPLE.org:443#frag").as_deref(),
            Some("https://example.org/")
        );
    }
}
