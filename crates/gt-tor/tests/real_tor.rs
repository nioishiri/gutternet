//! Real Tor integration test. Ignored by default because it needs a working
//! Tor network and a `tor` binary.
//!
//! Run manually with:
//! `cargo test -p gt-tor --test real_tor -- --ignored --nocapture`
//!
//! Optional test-only configuration:
//! - `GUTTERNET_REAL_TOR_SNOWFLAKE=1`: use the built-in Snowflake bridges.
//! - `GUTTERNET_REAL_TOR_BRIDGES_FILE=<path>`: read bridge lines from a file.
//! - `GUTTERNET_REAL_TOR_BOOTSTRAP_TIMEOUT_SECS` (default 180).
//! - `GUTTERNET_REAL_TOR_CONNECT_TIMEOUT_SECS` (default 120).
//! - `GUTTERNET_TOR_BIN` / `GUTTERNET_PT_BIN` are resolved by `gt-tor`.

use std::path::Path;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gt_tor::{DEFAULT_SNOWFLAKE_BRIDGES, TorConfig, TorError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const DEFAULT_BOOTSTRAP_TIMEOUT_SECS: u64 = 180;
const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 120;

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn unique_temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("gt-tor-real-{}-{nanos}", std::process::id()))
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn read_bridge_file(path: &Path) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("failed to read bridges file {}: {err}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect())
}

fn env_timeout_secs(name: &str, default_secs: u64) -> Result<Duration, String> {
    match env_non_empty(name) {
        None => Ok(Duration::from_secs(default_secs)),
        Some(raw) => {
            let secs: u64 = raw
                .trim()
                .parse()
                .map_err(|_| format!("{name} must be an integer number of seconds"))?;
            if secs == 0 {
                return Err(format!("{name} must be greater than zero"));
            }
            Ok(Duration::from_secs(secs))
        }
    }
}

struct TestEnv {
    bridges: Vec<String>,
    bridge_mode: &'static str,
    bootstrap_timeout: Duration,
    connect_timeout: Duration,
}

impl TestEnv {
    fn from_env() -> Result<Self, String> {
        let snowflake = env_non_empty("GUTTERNET_REAL_TOR_SNOWFLAKE");
        let bridges_file = env_non_empty("GUTTERNET_REAL_TOR_BRIDGES_FILE");
        if snowflake.is_some() && bridges_file.is_some() {
            return Err(
                "GUTTERNET_REAL_TOR_SNOWFLAKE and GUTTERNET_REAL_TOR_BRIDGES_FILE cannot be combined"
                    .to_string(),
            );
        }

        let (bridges, bridge_mode) = if snowflake.is_some() {
            (
                DEFAULT_SNOWFLAKE_BRIDGES
                    .iter()
                    .map(|line| (*line).to_string())
                    .collect(),
                "snowflake",
            )
        } else if let Some(path) = bridges_file {
            let parsed = read_bridge_file(Path::new(&path))?;
            if parsed.is_empty() {
                return Err(format!("bridges file {path} contains no bridge lines"));
            }
            (parsed, "bridges-file")
        } else {
            (Vec::new(), "direct")
        };

        let bootstrap_timeout = env_timeout_secs(
            "GUTTERNET_REAL_TOR_BOOTSTRAP_TIMEOUT_SECS",
            DEFAULT_BOOTSTRAP_TIMEOUT_SECS,
        )?;
        let connect_timeout = env_timeout_secs(
            "GUTTERNET_REAL_TOR_CONNECT_TIMEOUT_SECS",
            DEFAULT_CONNECT_TIMEOUT_SECS,
        )?;

        Ok(Self {
            bridges,
            bridge_mode,
            bootstrap_timeout,
            connect_timeout,
        })
    }
}

fn sanitize_summary(summary: &str) -> String {
    let cleaned: String = summary
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(120)
        .collect();
    cleaned.trim().to_string()
}

/// Returns a small error category summary that never includes Tor log tails,
/// onion addresses, private keys, or bridge lines.
fn sanitize_tor_error(err: &TorError) -> String {
    match err {
        TorError::Io(io_err) => format!("Io({:?})", io_err.kind()),
        TorError::Spawn { .. } => "Spawn".to_string(),
        TorError::ProcessExited { status, .. } => {
            format!("ProcessExited(status={})", sanitize_summary(status))
        }
        TorError::ControlPortTimeout { timeout, .. } => {
            format!("ControlPortTimeout(timeout={timeout:?})")
        }
        TorError::ControlClosed => "ControlClosed".to_string(),
        TorError::ControlProtocol(_) => "ControlProtocol".to_string(),
        TorError::Authentication(_) => "Authentication".to_string(),
        TorError::ControlCommand(_) => "ControlCommand".to_string(),
        TorError::Socks5(_) => "Socks5".to_string(),
        TorError::BootstrapTimeout { progress, summary } => format!(
            "BootstrapTimeout(progress={progress}%, summary={})",
            sanitize_summary(summary)
        ),
        TorError::InvalidPrivateKey(_) => "InvalidPrivateKey".to_string(),
        TorError::InvalidOnionAddress(_) => "InvalidOnionAddress".to_string(),
        TorError::InvalidPort(_) => "InvalidPort".to_string(),
        TorError::InvalidHost(_) => "InvalidHost".to_string(),
        TorError::PluggableTransportNotFound(_) => "PluggableTransportNotFound".to_string(),
        TorError::Config(_) => "Config".to_string(),
    }
}

fn tor_result<T>(result: gt_tor::Result<T>, context: &str) -> T {
    match result {
        Ok(value) => value,
        Err(err) => panic!("{context}: {}", sanitize_tor_error(&err)),
    }
}

#[tokio::test]
#[ignore = "requires tor binary and Tor network access"]
async fn real_tor_bootstrap_publish_self_connect_and_shutdown() {
    let test_env = TestEnv::from_env()
        .unwrap_or_else(|err| panic!("invalid real_tor test configuration: {err}"));

    let data_dir = unique_temp_dir();
    let _guard = TempDirGuard(data_dir.clone());

    let mut config = TorConfig::new(&data_dir);
    config.bridges = test_env.bridges;
    config.bootstrap_timeout = test_env.bootstrap_timeout;

    let started = Instant::now();
    let tor = tor_result(gt_tor::SystemTor::start(config).await, "start isolated tor");
    println!(
        "tor started in {:?} (mode: {})",
        started.elapsed(),
        test_env.bridge_mode
    );

    let bootstrap_started = Instant::now();
    if let Err(err) = tor.wait_bootstrapped(test_env.bootstrap_timeout).await {
        let sanitized = sanitize_tor_error(&err);
        let _ = tor.shutdown().await;
        panic!("bootstrap failed: {sanitized}");
    }
    println!("bootstrap finished in {:?}", bootstrap_started.elapsed());

    let status = tor_result(tor.bootstrap_status().await, "bootstrap status");
    assert_eq!(status.bootstrap_percent, 100);
    assert!(status.ready);

    // Local echo server that the onion service forwards to.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let onion = tor_result(tor.publish_onion(local_port, None).await, "publish onion");
    assert!(onion.onion_address.ends_with(".onion"));
    assert_eq!(onion.onion_address.len(), 56 + ".onion".len());
    assert_eq!(onion.local_port, local_port);
    assert_eq!(onion.virtual_port, 80);
    let private_key = onion
        .private_key
        .clone()
        .expect("Tor should return PrivateKey for a new service");
    assert!(private_key.starts_with("ED25519-V3:"));

    let connect_started = Instant::now();
    let mut stream = tokio::time::timeout(
        test_env.connect_timeout,
        tor.connect(&onion.onion_address, 80),
    )
    .await
    .expect("connect timed out")
    .unwrap_or_else(|err| panic!("connect via onion failed: {}", sanitize_tor_error(&err)));
    println!("connected through onion in {:?}", connect_started.elapsed());

    stream.write_all(b"gutternet-ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut echoed = [0u8; 14];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut echoed))
        .await
        .expect("echo timed out")
        .expect("read echo failed");
    assert_eq!(&echoed, b"gutternet-ping");
    drop(stream);

    // Unpublish and restore the same service from its private key.
    tor_result(
        tor.unpublish_onion(&onion.onion_address).await,
        "unpublish onion",
    );
    let restored = tor_result(
        tor.publish_onion(local_port, Some(&private_key)).await,
        "restore onion",
    );
    assert!(
        restored.onion_address == onion.onion_address,
        "restored onion address differs from the original"
    );
    tor_result(
        tor.unpublish_onion(&restored.onion_address).await,
        "unpublish restored onion",
    );

    let shutdown_started = Instant::now();
    tor_result(tor.shutdown().await, "shutdown tor");
    println!("shutdown finished in {:?}", shutdown_started.elapsed());
    echo_task.abort();
    let _ = std::fs::remove_dir_all(&data_dir);
}
