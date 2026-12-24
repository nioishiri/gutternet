//! Isolated C Tor process management.
//!
//! Every [`SystemTor`] owns a private `tor` child process with its own
//! `DataDirectory`, its own `torrc`, an ephemeral `SocksPort` and an ephemeral
//! `ControlPort` protected by cookie authentication. The system Tor daemon and
//! the system torrc are never used.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::{Duration, Instant};

use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use crate::config::{TorConfig, resolve_pt_bin, resolve_tor_bin};
use crate::control::{ControlConnection, extract_bootstrap_phase};
use crate::error::{Result, TorError};
use crate::onion::{build_add_onion_command, normalize_onion_id, parse_add_onion_reply};
use crate::socks::connect_via_socks5;
use crate::{OnionService, TorStatus, TorStream};

/// Upper bound for waiting for the control port after spawning `tor`.
const MAX_CONTROL_WAIT: Duration = Duration::from_secs(30);
/// How often we poll the control port while starting.
const CONTROL_POLL_INTERVAL: Duration = Duration::from_millis(100);
/// Bound on a single cookie/connect/authenticate attempt.
const CONTROL_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
/// Bootstrap poll interval.
const BOOTSTRAP_POLL_INTERVAL: Duration = Duration::from_millis(500);
/// How long `shutdown` waits after `SIGNAL SHUTDOWN` before killing.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);
/// How long `shutdown` waits for the `SIGNAL SHUTDOWN` reply.
const SIGNAL_REPLY_TIMEOUT: Duration = Duration::from_secs(2);

/// Filesystem layout under `<data_dir>/tor/`.
#[derive(Debug, Clone)]
struct TorPaths {
    data_dir: PathBuf,
    torrc: PathBuf,
    cookie: PathBuf,
    log: PathBuf,
    stderr_log: PathBuf,
}

/// An isolated Tor process with an authenticated control connection.
pub struct SystemTor {
    paths: TorPaths,
    socks_port: u16,
    control_port: u16,
    child: Mutex<Option<Child>>,
    control: Mutex<ControlConnection>,
}

impl std::fmt::Debug for SystemTor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemTor")
            .field("socks_port", &self.socks_port)
            .field("control_port", &self.control_port)
            .field("torrc", &self.paths.torrc)
            .finish_non_exhaustive()
    }
}

impl SystemTor {
    /// Starts an isolated `tor` process and waits until its control port
    /// accepts cookie authentication.
    ///
    /// This does not wait for the Tor network bootstrap to finish; use
    /// [`SystemTor::wait_bootstrapped`] or [`SystemTor::bootstrap_status`].
    pub async fn start(config: TorConfig) -> Result<Self> {
        let tor_bin = resolve_tor_bin(&config);
        let paths = prepare_paths(&config).await?;
        let (socks_port, control_port) = pick_free_ports()?;
        let geoip_lines = bundled_geoip_lines(&tor_bin)?;
        let mut extra_lines = Vec::new();
        if !config.bridges.is_empty() {
            let pt_bin = resolve_pt_executable(&config, &tor_bin)?;
            extra_lines.extend(bridge_torrc_lines(&config.bridges, &pt_bin)?);
        }
        extra_lines.extend(config.extra_torrc_lines.iter().cloned());
        let torrc_contents =
            build_torrc(&paths, socks_port, control_port, &geoip_lines, &extra_lines)?;
        write_private_file(&paths.torrc, torrc_contents.as_bytes()).await?;

        // Truncate the stderr capture file and obtain a handle for the child.
        write_private_file(&paths.stderr_log, b"").await?;
        let stderr_file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&paths.stderr_log)?;

        let mut command = Command::new(&tor_bin);
        command
            .arg("-f")
            .arg(&paths.torrc)
            .arg("--ignore-missing-torrc")
            .arg("--defaults-torrc")
            .arg("/dev/null")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .kill_on_drop(true);
        configure_bundled_library_path(&mut command, &tor_bin);

        let mut child = command.spawn().map_err(|source| TorError::Spawn {
            bin: tor_bin.clone(),
            source,
        })?;

        let control_wait = config.bootstrap_timeout.min(MAX_CONTROL_WAIT);
        let deadline = Instant::now() + control_wait;
        let mut last_error: Option<String>;

        loop {
            if let Some(status) = child.try_wait()? {
                return Err(TorError::ProcessExited {
                    status: format_exit_status(status),
                    log_tail: read_log_tail(&paths),
                });
            }

            let attempt = tokio::time::timeout(
                CONTROL_ATTEMPT_TIMEOUT,
                attempt_control_connection(control_port, &paths.cookie),
            )
            .await;
            match attempt {
                Ok(Ok(control)) => {
                    // Tor creates its log file with 0640; tighten it to 0600.
                    let _ = set_mode(&paths.log, 0o600);
                    tracing::info!(
                        socks_port,
                        control_port,
                        torrc = %paths.torrc.display(),
                        "started isolated tor process"
                    );
                    return Ok(Self {
                        paths,
                        socks_port,
                        control_port,
                        child: Mutex::new(Some(child)),
                        control: Mutex::new(control),
                    });
                }
                Ok(Err(err)) => last_error = Some(err.to_string()),
                Err(_) => last_error = Some("control attempt timed out".to_string()),
            }

            let now = Instant::now();
            if now >= deadline {
                let mut tail = read_log_tail(&paths);
                if let Some(err) = last_error {
                    tail = format!("last error: {err}; {tail}");
                }
                let _ = child.kill().await;
                return Err(TorError::ControlPortTimeout {
                    timeout: control_wait,
                    log_tail: tail,
                });
            }
            let sleep_for = std::cmp::min(CONTROL_POLL_INTERVAL, deadline - now);
            tokio::time::sleep(sleep_for).await;
        }
    }

    /// Local SOCKS5 port on `127.0.0.1`.
    pub fn socks_port(&self) -> u16 {
        self.socks_port
    }

    /// Local control port on `127.0.0.1`.
    pub fn control_port(&self) -> u16 {
        self.control_port
    }

    /// Queries `GETINFO status/bootstrap-phase`.
    pub async fn bootstrap_status(&self) -> Result<TorStatus> {
        if let Some(status) = self.process_exit_status().await? {
            return Err(TorError::ProcessExited {
                status,
                log_tail: read_log_tail(&self.paths),
            });
        }

        let mut control = self.control.lock().await;
        let reply = match control.command("GETINFO status/bootstrap-phase").await {
            Ok(reply) => reply,
            Err(err) => {
                if matches!(err, TorError::ControlClosed | TorError::Io(_)) {
                    drop(control);
                    if let Some(status) = self.process_exit_status().await? {
                        return Err(TorError::ProcessExited {
                            status,
                            log_tail: read_log_tail(&self.paths),
                        });
                    }
                }
                return Err(err);
            }
        };
        extract_bootstrap_phase(&reply)
    }

    /// Waits until bootstrap reaches 100%, polling roughly every 500ms.
    ///
    /// Returns an error if the Tor process exits, if the control connection
    /// fails, or if `timeout` elapses first.
    pub async fn wait_bootstrapped(&self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;

        loop {
            let status = self.bootstrap_status().await?;
            if status.ready {
                tracing::info!(
                    bootstrap_percent = status.bootstrap_percent,
                    "tor bootstrap complete"
                );
                return Ok(());
            }

            let now = Instant::now();
            if now >= deadline {
                return Err(TorError::BootstrapTimeout {
                    progress: status.bootstrap_percent,
                    summary: status.summary,
                });
            }
            let sleep_for = std::cmp::min(BOOTSTRAP_POLL_INTERVAL, deadline - now);
            tokio::time::sleep(sleep_for).await;
        }
    }

    /// Opens a TCP stream to `host:port` through this process's SOCKS5 port.
    ///
    /// The host is always sent as a domain name (remote DNS), so `.onion`
    /// addresses are never resolved locally.
    pub async fn connect(&self, host: &str, port: u16) -> Result<TorStream> {
        connect_via_socks5(self.socks_port, host, port).await
    }

    /// Publishes a v3 onion service mapping virtual port 80 to `local_port`.
    ///
    /// With `private_key = None` Tor generates a new key; with
    /// `Some("ED25519-V3:<base64>")` the same onion address is restored.
    pub async fn publish_onion(
        &self,
        local_port: u16,
        private_key: Option<&str>,
    ) -> Result<OnionService> {
        let command = build_add_onion_command(local_port, private_key)?;
        let mut control = self.control.lock().await;
        let reply = control.command(&command).await?;
        parse_add_onion_reply(&reply, local_port, private_key)
    }

    /// Removes a previously published onion service (`DEL_ONION`).
    ///
    /// `onion_address` may be given with or without the `.onion` suffix.
    pub async fn unpublish_onion(&self, onion_address: &str) -> Result<()> {
        let service_id = normalize_onion_id(onion_address)?;
        let command = format!("DEL_ONION {service_id}");
        let mut control = self.control.lock().await;
        let reply = control.command(&command).await?;
        if reply.is_ok() {
            Ok(())
        } else {
            Err(TorError::ControlCommand(format!(
                "DEL_ONION failed: {}",
                reply.error_summary()
            )))
        }
    }

    /// Gracefully stops the Tor process (`SIGNAL SHUTDOWN`), waits for it, and
    /// kills it if it does not exit in time.
    pub async fn shutdown(self) -> Result<()> {
        {
            let mut control = self.control.lock().await;
            match tokio::time::timeout(SIGNAL_REPLY_TIMEOUT, control.command("SIGNAL SHUTDOWN"))
                .await
            {
                Ok(Ok(reply)) => {
                    if !reply.is_ok() {
                        tracing::debug!("SIGNAL SHUTDOWN returned {}", reply.code);
                    }
                }
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, "SIGNAL SHUTDOWN could not be sent");
                }
                Err(_) => tracing::debug!("timed out waiting for SIGNAL SHUTDOWN reply"),
            }
        }

        let child = self.child.lock().await.take();
        let result = if let Some(mut child) = child {
            match tokio::time::timeout(SHUTDOWN_GRACE, child.wait()).await {
                Ok(Ok(_status)) => Ok(()),
                Ok(Err(err)) => Err(TorError::Io(err)),
                Err(_) => {
                    tracing::warn!("isolated tor process did not exit in time; killing it");
                    let _ = child.start_kill();
                    child.wait().await.map(|_| ()).map_err(TorError::Io)
                }
            }
        } else {
            Ok(())
        };

        // Tor removes the cookie itself on clean shutdown; clean up leftovers.
        let _ = tokio::fs::remove_file(&self.paths.cookie).await;
        tracing::info!("stopped isolated tor process");
        result
    }

    /// Returns `Some(exit status)` if the child has already exited.
    async fn process_exit_status(&self) -> Result<Option<String>> {
        let mut guard = self.child.lock().await;
        match guard.as_mut() {
            Some(child) => Ok(child.try_wait()?.map(format_exit_status)),
            None => Ok(None),
        }
    }
}

impl Drop for SystemTor {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.child.try_lock()
            && let Some(child) = guard.as_mut()
        {
            let _ = child.start_kill();
        }
    }
}

/// Creates private directories, writes the torrc, and resolves paths.
async fn prepare_paths(config: &TorConfig) -> Result<TorPaths> {
    if config.data_dir.as_os_str().is_empty() {
        return Err(TorError::Config("data_dir must not be empty".into()));
    }
    let root = std::path::absolute(&config.data_dir)?;
    let root_str = root.to_string_lossy();
    if root_str.contains(['\n', '\r']) {
        return Err(TorError::Config(
            "data_dir must not contain line breaks".into(),
        ));
    }

    let root_existed = root.try_exists()?;
    tokio::fs::create_dir_all(&root).await?;
    if !root_existed {
        set_mode(&root, 0o700)?;
    }

    let tor_dir = root.join("tor");
    let data_dir = tor_dir.join("data");
    create_private_dir(&tor_dir).await?;
    create_private_dir(&data_dir).await?;

    Ok(TorPaths {
        torrc: tor_dir.join("torrc"),
        cookie: tor_dir.join("control_auth_cookie"),
        log: tor_dir.join("tor.log"),
        stderr_log: tor_dir.join("tor-stderr.log"),
        data_dir,
    })
}

/// Builds torrc lines for `geoip`/`geoip6` files shipped next to a bundled
/// Tor executable, so a relocatable runtime does not depend on compiled-in
/// system paths.
fn bundled_geoip_lines(tor_bin: &Path) -> Result<Vec<String>> {
    let Some(dir) = tor_bin.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(Vec::new());
    };
    let mut lines = Vec::new();
    for (file, directive) in [("geoip", "GeoIPFile"), ("geoip6", "GeoIPv6File")] {
        let path = dir.join(file);
        if path.is_file() {
            lines.push(format!("{directive} {}", torrc_quote(&path)?));
        }
    }
    Ok(lines)
}

/// Pluggable transports implemented by the bundled `lyrebird` binary.
const LYREBIRD_TRANSPORTS: [&str; 7] = [
    "meek_lite",
    "obfs2",
    "obfs3",
    "obfs4",
    "scramblesuit",
    "snowflake",
    "webtunnel",
];

/// Resolves the `lyrebird` binary and verifies that an executable file exists.
fn resolve_pt_executable(config: &TorConfig, tor_bin: &Path) -> Result<PathBuf> {
    let candidate = resolve_pt_bin(config, tor_bin);
    if candidate.is_absolute() || candidate.components().count() > 1 {
        if candidate.is_file() {
            return Ok(candidate);
        }
        return Err(TorError::PluggableTransportNotFound(candidate));
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let full = dir.join(&candidate);
            if full.is_file() {
                return Ok(full);
            }
        }
    }
    Err(TorError::PluggableTransportNotFound(candidate))
}

/// Converts user-supplied bridge lines into torrc directives using the
/// bundled `lyrebird` pluggable transport.
fn bridge_torrc_lines(bridges: &[String], pt_bin: &Path) -> Result<Vec<String>> {
    let mut normalized = Vec::new();
    let mut transports: Vec<&'static str> = Vec::new();
    for raw in bridges {
        if raw.contains(['\n', '\r']) {
            return Err(TorError::Config("bridge lines must be single lines".into()));
        }
        if raw.chars().any(|c| c.is_control()) {
            return Err(TorError::Config(
                "bridge lines must not contain control characters".into(),
            ));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let stripped = trimmed
            .strip_prefix("Bridge ")
            .or_else(|| trimmed.strip_prefix("bridge "))
            .map(str::trim)
            .unwrap_or(trimmed);
        if stripped.is_empty() {
            return Err(TorError::Config(
                "bridge line is empty after removing the Bridge prefix".into(),
            ));
        }
        let transport = stripped.split_whitespace().next().unwrap_or_default();
        let Some(transport) = LYREBIRD_TRANSPORTS
            .iter()
            .copied()
            .find(|known| *known == transport)
        else {
            return Err(TorError::Config(format!(
                "unsupported bridge transport: {transport} (lyrebird supports {})",
                LYREBIRD_TRANSPORTS.join(", ")
            )));
        };
        if !transports.contains(&transport) {
            transports.push(transport);
        }
        normalized.push(stripped.to_string());
    }
    if normalized.is_empty() {
        return Err(TorError::Config(
            "bridges are configured but no bridge lines were supplied".into(),
        ));
    }
    // Tor passes the `exec` command line to the OS without stripping torrc
    // quotes, so the path must be emitted raw and must not contain whitespace
    // or control characters.
    let pt_path = torrc_raw_path(pt_bin)?;
    if pt_path.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(TorError::Config(
            "pluggable transport path must not contain whitespace or control characters".into(),
        ));
    }
    let mut lines = Vec::with_capacity(normalized.len() + 2);
    lines.push("UseBridges 1".to_string());
    lines.push(format!(
        "ClientTransportPlugin {} exec {}",
        transports.join(","),
        pt_path
    ));
    for line in normalized {
        lines.push(format!("Bridge {line}"));
    }
    Ok(lines)
}

/// Builds the torrc contents for an isolated instance.
fn build_torrc(
    paths: &TorPaths,
    socks_port: u16,
    control_port: u16,
    geoip_lines: &[String],
    extra_lines: &[String],
) -> Result<String> {
    let data_dir = torrc_quote(&paths.data_dir)?;
    let cookie = torrc_quote(&paths.cookie)?;
    // `Log notice file` treats the rest of the line as a literal filename and
    // does not strip quotes, so this path must not be quoted.
    let log = torrc_raw_path(&paths.log)?;

    let mut lines = vec![
        format!("DataDirectory {data_dir}"),
        format!("SocksPort 127.0.0.1:{socks_port}"),
        format!("ControlPort 127.0.0.1:{control_port}"),
        "CookieAuthentication 1".to_string(),
        format!("CookieAuthFile {cookie}"),
        format!("Log notice file {log}"),
        "ClientUseIPv4 1".to_string(),
        "ClientUseIPv6 0".to_string(),
    ];
    lines.extend(geoip_lines.iter().cloned());

    for line in extra_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if line.contains(['\n', '\r']) {
            return Err(TorError::Config(
                "extra_torrc_lines entries must be single lines".into(),
            ));
        }
        lines.push(line.clone());
    }

    Ok(format!("{}\n", lines.join("\n")))
}

/// Returns a path for torrc options that do not strip quotes (like
/// `Log notice file`), rejecting characters that would break the line.
fn torrc_raw_path(path: &Path) -> Result<&str> {
    let s = path
        .to_str()
        .ok_or_else(|| TorError::Config("paths must be valid UTF-8 for torrc".into()))?;
    if s.contains(['"', '\n', '\r']) {
        return Err(TorError::Config(
            "paths must not contain quotes or line breaks".into(),
        ));
    }
    Ok(s)
}

/// Quotes a filesystem path for a torrc option.
fn torrc_quote(path: &Path) -> Result<String> {
    let s = torrc_raw_path(path)?;
    Ok(format!("\"{}\"", s.replace('\\', "\\\\")))
}

/// Creates a directory tree (no permission changes here).
async fn create_private_dir(path: &Path) -> Result<()> {
    if let Err(err) = tokio::fs::create_dir_all(path).await {
        return Err(TorError::Io(err));
    }
    set_mode(path, 0o700)?;
    Ok(())
}

/// Writes a file with mode `0600` on Unix.
async fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    tokio::fs::write(path, contents).await?;
    set_mode(path, 0o600)?;
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

/// Picks two distinct free loopback ports.
fn pick_free_ports() -> Result<(u16, u16)> {
    for _ in 0..16 {
        let socks_listener = TcpListener::bind(("127.0.0.1", 0))?;
        let control_listener = TcpListener::bind(("127.0.0.1", 0))?;
        let socks = socks_listener.local_addr()?.port();
        let control = control_listener.local_addr()?.port();
        drop(control_listener);
        drop(socks_listener);
        if socks != control {
            return Ok((socks, control));
        }
    }
    Err(TorError::Io(std::io::Error::other(
        "could not allocate distinct local ports",
    )))
}

/// Tries to read the cookie, connect, and authenticate once.
async fn attempt_control_connection(
    control_port: u16,
    cookie_path: &Path,
) -> Result<ControlConnection> {
    let cookie = tokio::fs::read(cookie_path).await?;
    if cookie.is_empty() {
        return Err(TorError::ControlProtocol(
            "cookie file is empty (not ready yet)".into(),
        ));
    }
    let mut control = ControlConnection::connect(control_port).await?;
    control.authenticate_cookie(&cookie).await?;
    Ok(control)
}

/// Formats an exit status without losing the signal information.
fn format_exit_status(status: ExitStatus) -> String {
    match status.code() {
        Some(code) => format!("exit code {code}"),
        None => status.to_string(),
    }
}

/// Returns the last lines of the Tor log files for error reporting.
fn read_log_tail(paths: &TorPaths) -> String {
    let mut parts = Vec::new();
    if let Some(tail) = tail_of_file(&paths.log, 20)
        && !tail.trim().is_empty()
    {
        parts.push(format!("tor.log:\n{tail}"));
    }
    if let Some(tail) = tail_of_file(&paths.stderr_log, 20)
        && !tail.trim().is_empty()
    {
        parts.push(format!("stderr:\n{tail}"));
    }
    if parts.is_empty() {
        "<no log output>".to_string()
    } else {
        parts.join("\n")
    }
}

fn tail_of_file(path: &Path, max_lines: usize) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let start = bytes.len().saturating_sub(16 * 1024);
    let text = String::from_utf8_lossy(&bytes[start..]);
    let mut lines: Vec<&str> = text.lines().rev().take(max_lines).collect();
    lines.reverse();
    Some(lines.join("\n"))
}

/// Returns the directory next to the Tor binary when it ships its own shared
/// libraries (as the bundled tor-expert-bundle runtime does).
#[cfg(target_os = "linux")]
fn bundled_library_dir(tor_bin: &Path) -> Option<PathBuf> {
    let dir = tor_bin.parent().filter(|p| !p.as_os_str().is_empty())?;
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("lib") && name.contains(".so") {
            return Some(dir.to_path_buf());
        }
    }
    None
}

/// Makes the Tor child load shared libraries shipped next to it without
/// modifying the unmodified Tor binary or relying on system library paths.
#[cfg(target_os = "linux")]
fn configure_bundled_library_path(command: &mut Command, tor_bin: &Path) {
    let Some(lib_dir) = bundled_library_dir(tor_bin) else {
        return;
    };
    let mut paths = vec![lib_dir];
    if let Some(existing) = std::env::var_os("LD_LIBRARY_PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    if let Ok(joined) = std::env::join_paths(paths) {
        command.env("LD_LIBRARY_PATH", joined);
    }
}

#[cfg(not(target_os = "linux"))]
fn configure_bundled_library_path(_command: &mut Command, _tor_bin: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_paths() -> TorPaths {
        let base = PathBuf::from("/tmp/gt-example");
        let tor_dir = base.join("tor");
        TorPaths {
            data_dir: tor_dir.join("data"),
            torrc: tor_dir.join("torrc"),
            cookie: tor_dir.join("control_auth_cookie"),
            log: tor_dir.join("tor.log"),
            stderr_log: tor_dir.join("tor-stderr.log"),
        }
    }

    #[test]
    fn torrc_contains_isolated_options() {
        let paths = sample_paths();
        let rc = build_torrc(
            &paths,
            1111,
            2222,
            &[],
            &[
                "UseBridges 1".to_string(),
                "Bridge obfs4 127.0.0.1:1234".to_string(),
                String::new(),
                "# a comment".to_string(),
            ],
        )
        .unwrap();
        let lines: Vec<&str> = rc.lines().collect();
        assert!(lines.contains(&"DataDirectory \"/tmp/gt-example/tor/data\""));
        assert!(lines.contains(&"SocksPort 127.0.0.1:1111"));
        assert!(lines.contains(&"ControlPort 127.0.0.1:2222"));
        assert!(lines.contains(&"CookieAuthentication 1"));
        assert!(lines.contains(&"CookieAuthFile \"/tmp/gt-example/tor/control_auth_cookie\""));
        assert!(lines.contains(&"Log notice file /tmp/gt-example/tor/tor.log"));
        assert!(lines.contains(&"ClientUseIPv4 1"));
        assert!(lines.contains(&"ClientUseIPv6 0"));
        let bridge_idx = lines
            .iter()
            .position(|l| *l == "Bridge obfs4 127.0.0.1:1234")
            .unwrap();
        let use_bridges_idx = lines.iter().position(|l| *l == "UseBridges 1").unwrap();
        let ipv6_idx = lines.iter().position(|l| *l == "ClientUseIPv6 0").unwrap();
        assert!(bridge_idx > ipv6_idx);
        assert!(use_bridges_idx > ipv6_idx);
        assert!(!rc.contains("# a comment"));
    }

    #[test]
    fn snowflake_preset_generates_bridge_torrc() {
        let lines: Vec<String> = crate::config::DEFAULT_SNOWFLAKE_BRIDGES
            .iter()
            .map(|line| (*line).to_string())
            .collect();
        let rc = bridge_torrc_lines(&lines, Path::new("/opt/tor/pluggable_transports/lyrebird"))
            .unwrap();
        assert_eq!(rc[0], "UseBridges 1");
        assert_eq!(
            rc[1],
            "ClientTransportPlugin snowflake exec /opt/tor/pluggable_transports/lyrebird"
        );
        assert_eq!(rc.len(), 4);
        assert_eq!(rc[2], format!("Bridge {}", lines[0]));
        assert_eq!(rc[3], format!("Bridge {}", lines[1]));
    }

    #[test]
    fn bridge_lines_accept_prefix_and_multiple_transports() {
        let lines = vec![
            "Bridge obfs4 127.0.0.1:1234 cert=abc".to_string(),
            "webtunnel https://example.onion/path".to_string(),
            "Bridge obfs4 127.0.0.1:5678 cert=def".to_string(),
            String::new(),
            "# comment".to_string(),
        ];
        let rc = bridge_torrc_lines(&lines, Path::new("/usr/bin/lyrebird")).unwrap();
        assert_eq!(rc[0], "UseBridges 1");
        assert_eq!(
            rc[1],
            "ClientTransportPlugin obfs4,webtunnel exec /usr/bin/lyrebird"
        );
        assert_eq!(rc[2], "Bridge obfs4 127.0.0.1:1234 cert=abc");
        assert_eq!(rc[3], "Bridge webtunnel https://example.onion/path");
        assert_eq!(rc[4], "Bridge obfs4 127.0.0.1:5678 cert=def");
    }

    #[test]
    fn bridge_lines_reject_unsupported_or_malformed_lines() {
        let pt = Path::new("/usr/bin/lyrebird");
        for bad in [
            "conjure https://example.invalid".to_string(),
            "unknown 127.0.0.1:80".to_string(),
            "snowflake 127.0.0.1:80\nBridge evil".to_string(),
            "snowflake 127.0.0.1:80\r".to_string(),
            "snowflake\t127.0.0.1:80".to_string(),
            "Bridge ".to_string(),
        ] {
            let err = bridge_torrc_lines(&[bad], pt).unwrap_err();
            assert!(matches!(err, TorError::Config(_)), "err: {err:?}");
        }
        let err = bridge_torrc_lines(&["# only a comment".to_string()], pt).unwrap_err();
        assert!(matches!(err, TorError::Config(_)), "err: {err:?}");
        for bad_pt in [
            "/opt/with space/lyrebird",
            "/opt/with\"quote/lyrebird",
            "/opt/with\u{1}control/lyrebird",
        ] {
            let err = bridge_torrc_lines(
                &["snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72".to_string()],
                Path::new(bad_pt),
            )
            .unwrap_err();
            assert!(matches!(err, TorError::Config(_)), "err: {err:?}");
        }
    }

    #[test]
    fn missing_pt_binary_is_reported_before_spawn() {
        let mut cfg = TorConfig::new("/tmp/gt-pt-missing-data");
        cfg.pt_bin = Some(PathBuf::from("/nonexistent-lyrebird"));
        let err = resolve_pt_executable(&cfg, Path::new("tor")).unwrap_err();
        assert!(matches!(err, TorError::PluggableTransportNotFound(_)));
    }

    #[test]
    fn torrc_rejects_multiline_extra_line() {
        let paths = sample_paths();
        let err = build_torrc(
            &paths,
            1111,
            2222,
            &[],
            &["UseBridges 1\nBridge bad".to_string()],
        )
        .unwrap_err();
        assert!(matches!(err, TorError::Config(_)));
    }

    #[test]
    fn torrc_quotes_escapes_backslashes() {
        let q = torrc_quote(Path::new("/tmp/a\\b")).unwrap();
        assert_eq!(q, "\"/tmp/a\\\\b\"");
        assert!(torrc_quote(Path::new("/tmp/a\"b")).is_err());
    }

    #[test]
    fn bundled_geoip_files_add_torrc_directives() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gt-tor-geoip-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let tor_bin = dir.join("tor");
        std::fs::write(&tor_bin, b"").unwrap();
        std::fs::write(dir.join("geoip"), b"").unwrap();
        std::fs::write(dir.join("geoip6"), b"").unwrap();

        let geoip = bundled_geoip_lines(&tor_bin).unwrap();
        assert_eq!(
            geoip,
            vec![
                format!("GeoIPFile \"{}\"", dir.join("geoip").display()),
                format!("GeoIPv6File \"{}\"", dir.join("geoip6").display()),
            ]
        );
        let rc = build_torrc(&sample_paths(), 1111, 2222, &geoip, &[]).unwrap();
        assert!(rc.contains(&format!("GeoIPFile \"{}\"", dir.join("geoip").display())));
        assert!(rc.contains(&format!("GeoIPv6File \"{}\"", dir.join("geoip6").display())));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn geoip_absent_or_plain_tor_has_no_directives() {
        let geoip = bundled_geoip_lines(Path::new("tor")).unwrap();
        assert!(geoip.is_empty());
        let geoip = bundled_geoip_lines(Path::new("/nonexistent-dir/tor")).unwrap();
        assert!(geoip.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detects_shared_libraries_next_to_tor() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gt-tor-libs-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let tor_bin = dir.join("tor");
        std::fs::write(&tor_bin, b"").unwrap();
        assert_eq!(bundled_library_dir(&tor_bin), None);

        std::fs::write(dir.join("libevent-2.1.so.7"), b"").unwrap();
        assert_eq!(bundled_library_dir(&tor_bin), Some(dir.clone()));
        assert_eq!(bundled_library_dir(Path::new("tor")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn picks_two_distinct_ports() {
        let (a, b) = pick_free_ports().unwrap();
        assert_ne!(a, 0);
        assert_ne!(b, 0);
        assert_ne!(a, b);
    }

    #[test]
    fn exit_status_formatting() {
        let status = std::process::Command::new("true").status().unwrap();
        assert_eq!(format_exit_status(status), "exit code 0");
    }
}
