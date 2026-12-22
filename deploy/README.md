# Deploying the public rendezvous relay

These files are templates for a Linux VPS with systemd and Tor 0.4.9.x.
See [`docs/DEPLOYMENT.md`](../docs/DEPLOYMENT.md) for the full rationale and operating notes.

1. Build and install the relay binary:

   ```sh
   cargo build --release -p gt-relay
   sudo install -m 0755 target/release/gutternet-relay /usr/local/bin/gutternet-relay
   ```

2. Create the unprivileged service account:

   ```sh
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin gutternet
   ```

3. Install the systemd unit and start it:

   ```sh
   sudo install -m 0644 deploy/gutternet-relay.service /etc/systemd/system/gutternet-relay.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now gutternet-relay
   ```

4. Publish the relay as a Tor v3 onion service on port 80 -> 127.0.0.1:7777:

   ```sh
   sudo install -d -m 0700 -o debian-tor -g debian-tor /var/lib/tor/gutternet-relay
   sudo sh -c 'cat deploy/gutternet-relay.torrc >> /etc/tor/torrc'
   sudo systemctl restart tor
   sudo cat /var/lib/tor/gutternet-relay/hostname
   ```

   Adjust the Tor user/group on non-Debian systems. Do not add client
   authorization: the relay is intentionally reachable by anyone who knows its
   onion address.

5. Bake the printed `.onion` address into the client default (`DEFAULT_RELAY` in
   `crates/gt-app/src/backend.rs`, port 80) or pass it as `--relay <onion>` /
   `GUTTERNET_RELAY=<onion>`.

The relay is in-memory only, listens on loopback, and logs no slots, payloads or
peer addresses. Back up `/var/lib/tor/gutternet-relay/` offline if you want to
keep the same onion address after a rebuild (it contains the onion service keys).
