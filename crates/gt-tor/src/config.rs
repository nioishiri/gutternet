//! Configuration for the isolated Tor process.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default bootstrap timeout (seconds).
const DEFAULT_BOOTSTRAP_TIMEOUT_SECS: u64 = 180;

/// Configuration for [`crate::SystemTor`].
#[derive(Clone, Debug)]
pub struct TorConfig {
    /// Optional explicit path to the `tor` binary.
    ///
    /// Resolution order: this field, then the `GUTTERNET_TOR_BIN` environment
    /// variable (if non-empty), then a bundled `tor/tor` next to the running
    /// executable (as shipped in release archives), then `tor` from `PATH`.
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
    let env_bin = std::env::var_os("GUTTERNET_TOR_BIN").filter(|v| !v.is_empty());
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    resolve_tor_bin_with(config, env_bin, exe_dir.as_deref())
}

/// Resolves the Tor binary using explicit inputs so the resolution order can
/// be tested without touching the environment or the test executable's path.
pub(crate) fn resolve_tor_bin_with(
    config: &TorConfig,
    env_bin: Option<OsString>,
    exe_dir: Option<&Path>,
) -> PathBuf {
    if let Some(bin) = &config.tor_bin {
        return bin.clone();
    }
    if let Some(bin) = env_bin {
        return PathBuf::from(bin);
    }
    if let Some(dir) = exe_dir {
        let bundled = dir.join("tor").join("tor");
        if bundled.is_file() {
            return bundled;
        }
    }
    PathBuf::from("tor")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gt-tor-config-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config() -> TorConfig {
        TorConfig::new("/tmp/gt-config-data")
    }

    #[test]
    fn explicit_config_wins_over_env_and_bundled() {
        let dir = temp_dir("explicit");
        let bundled = dir.join("tor").join("tor");
        std::fs::create_dir_all(bundled.parent().unwrap()).unwrap();
        std::fs::write(&bundled, b"").unwrap();

        let mut cfg = config();
        cfg.tor_bin = Some(PathBuf::from("/custom/tor"));
        let got = resolve_tor_bin_with(&cfg, Some(OsString::from("/env/tor")), Some(dir.as_path()));
        assert_eq!(got, PathBuf::from("/custom/tor"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn env_wins_over_bundled() {
        let dir = temp_dir("env");
        let bundled = dir.join("tor").join("tor");
        std::fs::create_dir_all(bundled.parent().unwrap()).unwrap();
        std::fs::write(&bundled, b"").unwrap();

        let got = resolve_tor_bin_with(
            &config(),
            Some(OsString::from("/env/tor")),
            Some(dir.as_path()),
        );
        assert_eq!(got, PathBuf::from("/env/tor"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundled_tor_next_to_exe_is_used_by_default() {
        let dir = temp_dir("bundled");
        let bundled = dir.join("tor").join("tor");
        std::fs::create_dir_all(bundled.parent().unwrap()).unwrap();
        std::fs::write(&bundled, b"").unwrap();

        let got = resolve_tor_bin_with(&config(), None, Some(dir.as_path()));
        assert_eq!(got, bundled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn falls_back_to_path_tor_without_bundle() {
        let dir = temp_dir("fallback");
        let got = resolve_tor_bin_with(&config(), None, Some(dir.as_path()));
        assert_eq!(got, PathBuf::from("tor"));
        assert_eq!(
            resolve_tor_bin_with(&config(), None, None),
            PathBuf::from("tor")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
