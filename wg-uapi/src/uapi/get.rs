use x25519_dalek::{PublicKey, StaticSecret};

use wg_traits::Configuration;

use super::{DeviceState, PeerState, error::ConfigError};

pub fn snapshot<C: Configuration<ConfigError, PeerState, PublicKey, StaticSecret>>(
    config: &C,
) -> DeviceState {
    DeviceState {
        private_key: config.get_private_key().map(|key| key.to_bytes()),
        listen_port: config.get_listen_port(),
        fwmark: config.get_fwmark(),
        peers: config.get_peers(),
    }
}

pub fn serialize(state: DeviceState) -> String {
    let mut result_pieces = Vec::new();

    let mut write = |key: &'static str, value: String| {
        debug_assert!(value.is_ascii());
        debug_assert!(key.is_ascii());

        log::trace!("UAPI: return : {}={}", key, value);

        result_pieces.push(format!("{key}={value}\n"));
    };

    // serialize interface
    if let Some(private_key) = state.private_key {
        write("private_key", hex::encode(private_key))
    }

    if let Some(port) = state.listen_port {
        write("listen_port", port.to_string())
    }

    if let Some(fwmark) = state.fwmark {
        write("fwmark", fwmark.to_string())
    }

    // serialize all peers
    let mut peers = state.peers;
    while let Some(p) = peers.pop() {
        write("public_key", hex::encode(p.public_key.as_bytes()));
        write("preshared_key", hex::encode(p.preshared_key));
        write("rx_bytes", p.rx_bytes.to_string());
        write("tx_bytes", p.tx_bytes.to_string());
        write(
            "persistent_keepalive_interval",
            p.persistent_keepalive_interval.to_string(),
        );

        if let Some((secs, nsecs)) = p.last_handshake_time {
            write("last_handshake_time_sec", secs.to_string());
            write("last_handshake_time_nsec", nsecs.to_string());
        }

        if let Some(endpoint) = p.endpoint {
            write("endpoint", endpoint.to_string());
        }

        for (ip, cidr) in p.allowed_ips {
            write("allowed_ip", ip.to_string() + "/" + &cidr.to_string());
        }
    }

    result_pieces.join("")
}
