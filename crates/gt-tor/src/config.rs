//! Configuration for the isolated Tor process.

use std::path::PathBuf;
use std::time::Duration;

/// Default bootstrap timeout (seconds).
const DEFAULT_BOOTSTRAP_TIMEOUT_SECS: u64 = 180;

/// Configuration for [`crate::SystemTor`].
#[derive(Clone, Debug)]
pub struct TorConfig {
    /// Optional explicit path to the `tor` binary.
    ///
    /// Resolution order: this field, then the `GUTTERNET_TOR_BIN` environment
    /// variable (if non-empty), then `tor` from `PATH`.
    pub tor_bin: Option<PathBuf>,
    /// Directory where `tor/` (state, logs, torrc, cookie) will be created with
    /// mode `0700` on Unix.
    pub data_dir: PathBuf,
    /// How long to wait for bootstrap to complete. Default: 180 seconds.
    pub bootstrap_timeout: Duration,
    /// Extra torrc lines appended verbatim (for example `UseBridges 1` and
    /// `Bridge ...` lines). Blank lines and `#` comments are skipped.
    pub extra_torrc_lines: Vec<String>,
}

impl TorConfig {
    /// Creates a config with the given data directory and a 180 second
    /// bootstrap timeout.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            tor_bin: None,
            data_dir: data_dir.into(),
            bootstrap_timeout: Duration::from_secs(DEFAULT_BOOTSTRAP_TIMEOUT_SECS),
            extra_torrc_lines: Vec::new(),
        }
    }
}

impl Default for TorConfig {
    fn default() -> Self {
        Self::new(default_data_dir())
    }
}

fn default_data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("gutternet");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".local/share/gutternet");
    }
    std::env::temp_dir().join("gutternet")
}

/// Resolves the Tor binary to execute.
pub(crate) fn resolve_tor_bin(config: &TorConfig) -> PathBuf {
    if let Some(bin) = &config.tor_bin {
        return bin.clone();
    }
    if let Some(bin) = std::env::var_os("GUTTERNET_TOR_BIN").filter(|v| !v.is_empty()) {
        return PathBuf::from(bin);
    }
    PathBuf::from("tor")
}
