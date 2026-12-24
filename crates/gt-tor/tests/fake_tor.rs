//! Lifecycle tests using a fake `tor` script (no real Tor or network needed).

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gt_tor::{SystemTor, TorConfig, TorError};

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("gt-tor-fake-{tag}-{nanos}"))
}

fn write_script(dir: &PathBuf, body: &str) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join("fake-tor.sh");
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[tokio::test]
async fn process_exit_is_reported_with_stderr_tail() {
    let base = unique_dir("exit");
    let script = write_script(&base.join("bin"), "echo 'fake tor exploded' >&2; exit 7");
    let data_dir = base.join("data");

    let mut config = TorConfig::new(&data_dir);
    config.tor_bin = Some(script);
    let err = match SystemTor::start(config).await {
        Ok(_) => panic!("fake tor should fail"),
        Err(err) => err,
    };
    match err {
        TorError::ProcessExited { status, log_tail } => {
            assert!(status.contains('7'), "status was: {status}");
            assert!(
                log_tail.contains("fake tor exploded"),
                "log tail was: {log_tail}"
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Layout and permissions were created before spawning tor.
    let torrc = data_dir.join("tor/torrc");
    let contents = std::fs::read_to_string(&torrc).unwrap();
    assert!(contents.contains("DataDirectory"));
    assert!(contents.contains("CookieAuthentication 1"));
    assert!(contents.contains("SocksPort 127.0.0.1:"));
    assert!(contents.contains("ControlPort 127.0.0.1:"));
    let mode = std::fs::metadata(&torrc).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let dir_mode = std::fs::metadata(data_dir.join("tor"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn control_port_timeout_kills_fake_tor() {
    let base = unique_dir("hang");
    let script = write_script(&base.join("bin"), "sleep 30");
    let data_dir = base.join("data");

    let mut config = TorConfig::new(&data_dir);
    config.tor_bin = Some(script);
    config.bootstrap_timeout = Duration::from_millis(400);

    let started = Instant::now();
    let err = match SystemTor::start(config).await {
        Ok(_) => panic!("fake tor never opens a control port"),
        Err(err) => err,
    };
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "timeout took too long: {elapsed:?}"
    );
    match err {
        TorError::ControlPortTimeout { log_tail, .. } => {
            assert!(log_tail.contains("last error"), "tail: {log_tail}");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn missing_tor_binary_is_a_spawn_error() {
    let base = unique_dir("missing");
    let mut config = TorConfig::new(base.join("data"));
    config.tor_bin = Some(base.join("does-not-exist-tor"));
    let err = SystemTor::start(config).await.unwrap_err();
    assert!(matches!(err, TorError::Spawn { .. }));
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn bridges_write_lyrebird_transport_and_bridge_lines() {
    let base = unique_dir("bridges");
    let script = write_script(&base.join("bin"), "echo 'fake tor exploded' >&2; exit 7");
    let pt = base.join("lyrebird");
    std::fs::create_dir_all(pt.parent().unwrap()).unwrap();
    std::fs::write(&pt, b"").unwrap();
    let data_dir = base.join("data");

    let mut config = TorConfig::new(&data_dir);
    config.tor_bin = Some(script);
    config.pt_bin = Some(pt.clone());
    config.bridges = vec![
        "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72".to_string(),
        "Bridge obfs4 127.0.0.1:1234 cert=abc".to_string(),
    ];
    let err = SystemTor::start(config).await.unwrap_err();
    assert!(
        matches!(err, TorError::ProcessExited { .. }),
        "err: {err:?}"
    );

    let contents = std::fs::read_to_string(data_dir.join("tor/torrc")).unwrap();
    assert!(contents.contains("UseBridges 1"));
    assert!(contents.contains(&format!(
        "ClientTransportPlugin snowflake,obfs4 exec {}",
        pt.display()
    )));
    assert!(
        contents.contains("Bridge snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72")
    );
    assert!(contents.contains("Bridge obfs4 127.0.0.1:1234 cert=abc"));
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn bridges_require_an_existing_lyrebird_binary() {
    let base = unique_dir("bridges-missing-pt");
    let script = write_script(&base.join("bin"), "exit 7");
    let data_dir = base.join("data");

    let mut config = TorConfig::new(&data_dir);
    config.tor_bin = Some(script);
    config.pt_bin = Some(base.join("does-not-exist-lyrebird"));
    config.bridges =
        vec!["snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72".to_string()];
    let err = SystemTor::start(config).await.unwrap_err();
    assert!(
        matches!(err, TorError::PluggableTransportNotFound(_)),
        "err: {err:?}"
    );
    assert!(!data_dir.join("tor/torrc").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn bundled_shared_libraries_are_exposed_to_tor_child() {
    let base = unique_dir("libs");
    let tor_dir = base.join("tor");
    std::fs::create_dir_all(&tor_dir).unwrap();
    std::fs::write(tor_dir.join("libevent-2.1.so.7"), b"").unwrap();
    let env_file = base.join("env.txt");
    let script = tor_dir.join("tor");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s' \"${{LD_LIBRARY_PATH:-}}\" > '{}'\nexit 7\n",
            env_file.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut config = TorConfig::new(base.join("data"));
    config.tor_bin = Some(script);
    let err = SystemTor::start(config).await.unwrap_err();
    assert!(
        matches!(err, TorError::ProcessExited { .. }),
        "err: {err:?}"
    );

    let got = std::fs::read_to_string(&env_file).unwrap();
    assert_eq!(
        got.split(':').next(),
        Some(tor_dir.to_string_lossy().as_ref()),
        "LD_LIBRARY_PATH was: {got}"
    );
    let _ = std::fs::remove_dir_all(&base);
}
