use x25519_dalek::{PublicKey, StaticSecret};

use wg_traits::Configuration;

use super::{
    PeerState,
    config_operation::{Operation, PeerConfig},
    error::ConfigError,
};

pub fn apply<C: Configuration<ConfigError, PeerState, PublicKey, StaticSecret>>(
    operations: Vec<Operation>,
    config: &mut C,
) -> Result<(), ConfigError> {
    for operation in operations {
        match operation {
            Operation::PrivateKey(key) => {
                config.set_private_key(key.map(StaticSecret::from));
            }
            Operation::ListenPort(port) => config.set_listen_port(port)?,
            Operation::FwMark(fwmark) => config.set_fwmark(fwmark)?,
            Operation::ReplacePeers => {
                for peer in config.get_peers() {
                    config.remove_peer(&peer.public_key);
                }
            }
            Operation::Peer(peer) => apply_peer(config, peer)?,
        }
    }

    Ok(())
}

fn apply_peer<C: Configuration<ConfigError, PeerState, PublicKey, StaticSecret>>(
    config: &C,
    peer: PeerConfig,
) -> Result<(), ConfigError> {
    if peer.remove {
        log::trace!("flush peer, remove peer");
        config.remove_peer(&peer.public_key);
        return Ok(());
    }

    if let Some(version) = peer.protocol_version {
        log::trace!("flush peer, set protocol_version {}", version);
        if version == 0 || version > config.get_protocol_version() {
            return Err(ConfigError::UnsupportedProtocolVersion);
        }
    }

    if !peer.update_only {
        log::trace!("flush peer, add peer");
        config.add_peer(&peer.public_key);
    }

    for (ip, cidr) in peer.allowed_ips {
        log::trace!("flush peer, add allowed_ips : {}/{}", ip, cidr);
        config.add_allowed_ip(&peer.public_key, ip, cidr);
    }

    if let Some(psk) = peer.preshared_key {
        log::trace!("flush peer, set preshared_key {}", hex::encode(psk));
        config.set_preshared_key(&peer.public_key, psk);
    }

    if let Some(secs) = peer.persistent_keepalive_interval {
        log::trace!("flush peer, set persistent_keepalive_interval {}", secs);
        config.set_persistent_keepalive_interval(&peer.public_key, secs);
    }

    if let Some(endpoint) = peer.endpoint {
        log::trace!("flush peer, set endpoint {}", endpoint);
        config.set_endpoint(&peer.public_key, endpoint);
    }

    Ok(())
}
