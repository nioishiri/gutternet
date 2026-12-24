//! GutterNet terminal client.

mod backend;
mod i18n;
mod model;
mod net;
mod storage;
mod ui;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use gt_tor::DEFAULT_SNOWFLAKE_BRIDGES;

use backend::{BackendConfig, DEFAULT_RELAY};
use i18n::Lang;
use net::RelayTarget;

/// GutterNet — anonymous P2P messenger over Tor.
#[derive(Debug, Parser)]
#[command(
    name = "gutternet",
    version,
    about = "Anonymous terminal-first P2P messenger over Tor"
)]
struct Args {
    /// Rendezvous relay address: <onion> (port 80) or <onion>:<port>.
    /// Defaults to GUTTERNET_RELAY or the built-in relay.
    #[arg(long)]
    relay: Option<String>,

    /// Development mode: no Tor, only loopback TCP. Provides NO anonymity.
    #[arg(long)]
    local: bool,

    /// Path to the tor executable (defaults to GUTTERNET_TOR_BIN, a bundled
    /// `tor/tor` next to this binary, or `tor` in PATH).
    #[arg(long)]
    tor_bin: Option<PathBuf>,

    /// Path to the lyrebird pluggable transport binary (defaults to
    /// GUTTERNET_PT_BIN, a bundled `tor/pluggable_transports/lyrebird`, or
    /// `lyrebird` in PATH). Used when bridges are configured.
    #[arg(long)]
    pt_bin: Option<PathBuf>,

    /// Use the built-in public Snowflake bridges with the bundled lyrebird.
    #[arg(long)]
    snowflake: bool,

    /// Use a Tor bridge line (repeatable, with or without a leading `Bridge `).
    #[arg(long, value_name = "LINE")]
    bridge: Vec<String>,

    /// Read Tor bridge lines from a file (one per line, `#` comments allowed).
    #[arg(long, value_name = "PATH")]
    bridges_file: Option<PathBuf>,

    /// Directory for Tor state and the encrypted vault.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Work without the encrypted vault: do not read or write chats, pins or history.
    #[arg(long)]
    ephemeral: bool,

    /// Persist message history in the encrypted vault (off by default).
    #[arg(long)]
    history: bool,

    /// Seconds to wait for Tor bootstrap before showing an error.
    #[arg(long, default_value_t = 180)]
    bootstrap_timeout_secs: u64,

    /// UI language: ru (default) or en. Also reads GUTTERNET_LANG.
    #[arg(long, value_name = "LANG")]
    lang: Option<String>,
}

fn default_data_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("gutternet");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".local/share/gutternet");
    }
    PathBuf::from("./gutternet-data")
}

fn fallback_relay(local: bool) -> Option<&'static str> {
    if local { None } else { DEFAULT_RELAY }
}

fn resolve_lang(cli: Option<String>, env: Option<String>) -> Result<Lang> {
    match cli.or_else(|| env.filter(|raw| !raw.trim().is_empty())) {
        Some(raw) => Lang::parse(&raw)
            .ok_or_else(|| anyhow::anyhow!("unsupported --lang value: {raw} (expected ru or en)")),
        None => Ok(Lang::default()),
    }
}

fn read_bridge_file(path: &Path) -> Result<Vec<String>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read bridges file {}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect())
}

fn resolve_bridges(
    snowflake: bool,
    cli_bridges: &[String],
    bridges_file: Option<&Path>,
    data_dir: &Path,
) -> Result<Vec<String>> {
    if snowflake {
        if !cli_bridges.is_empty() || bridges_file.is_some() {
            bail!("--snowflake cannot be combined with --bridge or --bridges-file");
        }
        return Ok(DEFAULT_SNOWFLAKE_BRIDGES
            .iter()
            .map(|line| (*line).to_string())
            .collect());
    }
    let mut bridges = cli_bridges.to_vec();
    if let Some(path) = bridges_file {
        let parsed = read_bridge_file(path)?;
        if parsed.is_empty() {
            bail!("bridges file {} contains no bridge lines", path.display());
        }
        bridges.extend(parsed);
    }
    if bridges.is_empty() {
        let auto = data_dir.join("bridges.txt");
        if auto.is_file() {
            let parsed = read_bridge_file(&auto)?;
            if parsed.is_empty() {
                bail!("bridges file {} contains no bridge lines", auto.display());
            }
            bridges = parsed;
        }
    }
    Ok(bridges)
}

fn main() -> Result<()> {
    let args = Args::parse();

    let relay_raw = args
        .relay
        .clone()
        .or_else(|| {
            std::env::var("GUTTERNET_RELAY")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| fallback_relay(args.local).map(str::to_string));
    let relay = match relay_raw {
        Some(raw) => Some(
            RelayTarget::parse(&raw).with_context(|| format!("invalid relay address: {raw}"))?,
        ),
        None => None,
    };

    let lang = resolve_lang(args.lang.clone(), std::env::var("GUTTERNET_LANG").ok())?;

    if args.local
        && let Some(relay) = &relay
        && !relay.is_loopback_literal()
    {
        bail!("--local only works with a loopback relay such as 127.0.0.1:7777");
    }

    if args.ephemeral && args.history {
        bail!("--history requires the encrypted vault and cannot be combined with --ephemeral");
    }

    if args.local && (args.snowflake || !args.bridge.is_empty() || args.bridges_file.is_some()) {
        bail!(
            "--snowflake, --bridge and --bridges-file require Tor mode and cannot be combined with --local"
        );
    }

    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    std::fs::create_dir_all(&data_dir)
        .with_context(|| format!("create data dir {}", data_dir.display()))?;
    let bridges = if args.local {
        Vec::new()
    } else {
        resolve_bridges(
            args.snowflake,
            &args.bridge,
            args.bridges_file.as_deref(),
            &data_dir,
        )?
    };

    let config = BackendConfig {
        relay,
        local: args.local,
        tor_bin: args.tor_bin,
        pt_bin: args.pt_bin,
        bridges,
        data_dir,
        bootstrap_timeout: Duration::from_secs(args.bootstrap_timeout_secs),
        ephemeral: args.ephemeral,
        history: args.history,
        lang,
    };

    ui::run_ui(config).map_err(|err| anyhow::anyhow!("OpenTUI error: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_mode_ignores_default_relay() {
        assert_eq!(fallback_relay(true), None);
        assert_eq!(fallback_relay(false), DEFAULT_RELAY);
    }

    #[test]
    fn language_resolution_prefers_cli_then_env_then_russian() {
        assert_eq!(resolve_lang(None, None).unwrap(), Lang::Russian);
        assert_eq!(
            resolve_lang(None, Some("  ".into())).unwrap(),
            Lang::Russian
        );
        assert_eq!(
            resolve_lang(None, Some("en_US.UTF-8".into())).unwrap(),
            Lang::English
        );
        assert_eq!(
            resolve_lang(Some("ru".into()), Some("en".into())).unwrap(),
            Lang::Russian
        );
        assert!(resolve_lang(Some("de".into()), None).is_err());
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gt-app-main-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn snowflake_preset_uses_builtin_bridge_lines() {
        let dir = temp_dir("snowflake");
        let bridges = resolve_bridges(true, &[], None, &dir).unwrap();
        assert_eq!(bridges.len(), DEFAULT_SNOWFLAKE_BRIDGES.len());
        assert_eq!(bridges[0], DEFAULT_SNOWFLAKE_BRIDGES[0]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snowflake_conflicts_with_explicit_bridge_options() {
        let dir = temp_dir("conflict");
        assert!(resolve_bridges(true, &["obfs4 127.0.0.1:1".into()], None, &dir).is_err());
        let file = dir.join("bridges.txt");
        std::fs::write(&file, "obfs4 127.0.0.1:1\n").unwrap();
        assert!(resolve_bridges(true, &[], Some(&file), &dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_and_bridges_file_lines_are_combined() {
        let dir = temp_dir("combine");
        let file = dir.join("list.txt");
        std::fs::write(&file, "# comment\n\nobfs4 127.0.0.1:2 cert=x\n").unwrap();
        let bridges =
            resolve_bridges(false, &["snowflake 127.0.0.1:1".into()], Some(&file), &dir).unwrap();
        assert_eq!(
            bridges,
            vec![
                "snowflake 127.0.0.1:1".to_string(),
                "obfs4 127.0.0.1:2 cert=x".to_string()
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bridges_txt_in_data_dir_is_loaded_by_default() {
        let dir = temp_dir("auto");
        assert!(resolve_bridges(false, &[], None, &dir).unwrap().is_empty());
        std::fs::write(
            dir.join("bridges.txt"),
            "# snowflake\nsnowflake 127.0.0.1:1 cert=x\n",
        )
        .unwrap();
        let bridges = resolve_bridges(false, &[], None, &dir).unwrap();
        assert_eq!(bridges, vec!["snowflake 127.0.0.1:1 cert=x".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_or_empty_bridges_file_is_an_error() {
        let dir = temp_dir("missing");
        let missing = dir.join("nope.txt");
        assert!(resolve_bridges(false, &[], Some(&missing), &dir).is_err());
        let empty = dir.join("empty.txt");
        std::fs::write(&empty, "# nothing here\n\n").unwrap();
        assert!(resolve_bridges(false, &[], Some(&empty), &dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
