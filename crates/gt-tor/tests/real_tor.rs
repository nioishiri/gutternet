//! Real Tor integration test. Ignored by default because it needs a working
//! Tor network and a `tor` binary.
//!
//! Run manually with:
//! `cargo test -p gt-tor --test real_tor -- --ignored --nocapture`

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gt_tor::TorConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

#[tokio::test]
#[ignore = "requires tor binary and Tor network access"]
async fn real_tor_bootstrap_publish_self_connect_and_shutdown() {
    let data_dir = unique_temp_dir();
    let _guard = TempDirGuard(data_dir.clone());

    let started = Instant::now();
    let tor = gt_tor::SystemTor::start(TorConfig::new(&data_dir))
        .await
        .expect("start isolated tor");
    println!(
        "tor started in {:?} (socks={}, control={})",
        started.elapsed(),
        tor.socks_port(),
        tor.control_port()
    );

    let bootstrap_started = Instant::now();
    if let Err(err) = tor.wait_bootstrapped(Duration::from_secs(120)).await {
        let _ = tor.shutdown().await;
        panic!("bootstrap failed: {err}");
    }
    println!("bootstrap finished in {:?}", bootstrap_started.elapsed());

    let status = tor.bootstrap_status().await.expect("bootstrap status");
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

    let onion = tor
        .publish_onion(local_port, None)
        .await
        .expect("publish onion");
    println!("published onion: {}", onion.onion_address);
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
        Duration::from_secs(90),
        tor.connect(&onion.onion_address, 80),
    )
    .await
    .expect("connect timed out")
    .expect("connect via onion failed");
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
    tor.unpublish_onion(&onion.onion_address)
        .await
        .expect("unpublish onion");
    let restored = tor
        .publish_onion(local_port, Some(&private_key))
        .await
        .expect("restore onion");
    assert_eq!(restored.onion_address, onion.onion_address);
    tor.unpublish_onion(&restored.onion_address)
        .await
        .expect("unpublish restored onion");

    let shutdown_started = Instant::now();
    tor.shutdown().await.expect("shutdown tor");
    println!("shutdown finished in {:?}", shutdown_started.elapsed());
    echo_task.abort();
    let _ = std::fs::remove_dir_all(&data_dir);
}
