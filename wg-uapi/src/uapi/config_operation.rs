use std::iter::Iterator;
use std::net::{IpAddr, SocketAddr};

use hex::FromHex;
use subtle::ConstantTimeEq;
use x25519_dalek::PublicKey;

use super::ConfigError;

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigOperation {
    Get,
    Set(Vec<Operation>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Operation {
    PrivateKey(Option<[u8; 32]>),
    ListenPort(u16),
    FwMark(Option<u32>),
    ReplacePeers,
    Peer(PeerConfig),
}

#[derive(Debug, PartialEq, Eq)]
pub struct PeerConfig {
    pub public_key: PublicKey,
    pub update_only: bool,
    pub allowed_ips: Vec<(IpAddr, u32)>,
    pub remove: bool,
    pub preshared_key: Option<[u8; 32]>,
    pub replace_allowed_ips: bool,
    pub persistent_keepalive_interval: Option<u64>,
    pub protocol_version: Option<usize>,
    pub endpoint: Option<SocketAddr>,
}

impl PeerConfig {
    fn new(public_key: PublicKey) -> Self {
        Self {
            public_key,
            update_only: false,
            allowed_ips: vec![],
            remove: false,
            preshared_key: None,
            replace_allowed_ips: false,
            persistent_keepalive_interval: None,
            protocol_version: None,
            endpoint: None,
        }
    }
}

pub fn parse_config_operation<'a, I: Iterator<Item = &'a str>>(
    mut lines: I,
) -> Result<ConfigOperation, ConfigError> {
    let first_line = match lines.next() {
        Some(line) => line,
        None => {
            log::error!("Empty line instead of operation");

            return Err(ConfigError::InvalidOperation);
        }
    };

    match first_line {
        "get=1" => Ok(ConfigOperation::Get),
        "set=1" => {
            let mut operations = Vec::new();
            let mut peer = None;

            for line in lines {
                let (key, value) = parse_key_value_pair(line)?;

                if key == "public_key" {
                    if let Some(peer) = peer.take() {
                        operations.push(Operation::Peer(peer));
                    }
                    peer = Some(PeerConfig::new(parse_public_key(&value)?));
                    continue;
                }

                match peer.as_mut() {
                    Some(peer) => parse_peer_operation(peer, &key, &value)?,
                    None => parse_interface_operation(&mut operations, &key, &value)?,
                }
            }

            if let Some(peer) = peer {
                operations.push(Operation::Peer(peer));
            }

            Ok(ConfigOperation::Set(operations))
        }
        op => {
            log::error!("Unknown operation: {op}");

            Err(ConfigError::InvalidOperation)
        }
    }
}

fn parse_interface_operation(
    operations: &mut Vec<Operation>,
    key: &str,
    value: &str,
) -> Result<(), ConfigError> {
    let operation = match key {
        "private_key" => {
            let key = parse_key(value)?;
            Operation::PrivateKey(if key.ct_eq(&[0u8; 32]).into() {
                None
            } else {
                Some(key)
            })
        }
        "listen_port" => {
            Operation::ListenPort(value.parse().map_err(|_| ConfigError::InvalidPortNumber)?)
        }
        "fwmark" => {
            let fwmark = value.parse().map_err(|_| ConfigError::InvalidFwmark)?;
            Operation::FwMark(if fwmark == 0 { None } else { Some(fwmark) })
        }
        "replace_peers" if value == "true" => Operation::ReplacePeers,
        "replace_peers" => return Err(ConfigError::UnsupportedValue),
        _ => return Err(ConfigError::InvalidKey),
    };

    operations.push(operation);
    Ok(())
}

fn parse_peer_operation(peer: &mut PeerConfig, key: &str, value: &str) -> Result<(), ConfigError> {
    match key {
        "remove" => peer.remove = true,
        "update_only" => peer.update_only = true,
        "preshared_key" => peer.preshared_key = Some(parse_key(value)?),
        "endpoint" => {
            peer.endpoint = Some(value.parse().map_err(|_| ConfigError::InvalidSocketAddr)?)
        }
        "persistent_keepalive_interval" => {
            peer.persistent_keepalive_interval = Some(
                value
                    .parse()
                    .map_err(|_| ConfigError::InvalidKeepaliveInterval)?,
            )
        }
        "replace_allowed_ips" => {
            peer.replace_allowed_ips = true;
            peer.allowed_ips.clear();
        }
        "allowed_ip" => {
            let mut split = value.splitn(2, '/');
            let addr = split.next().and_then(|part| part.parse().ok());
            let cidr = split.next().and_then(|part| part.parse().ok());
            match (addr, cidr) {
                (Some(addr), Some(cidr)) => peer.allowed_ips.push((addr, cidr)),
                _ => return Err(ConfigError::InvalidAllowedIp),
            }
        }
        "protocol_version" => {
            peer.protocol_version = Some(
                value
                    .parse()
                    .map_err(|_| ConfigError::UnsupportedProtocolVersion)?,
            )
        }
        _ => return Err(ConfigError::InvalidKey),
    }

    Ok(())
}

fn parse_key(value: &str) -> Result<[u8; 32], ConfigError> {
    <[u8; 32]>::from_hex(value).map_err(|_| ConfigError::InvalidHexValue)
}

fn parse_public_key(value: &str) -> Result<PublicKey, ConfigError> {
    Ok(PublicKey::from(parse_key(value)?))
}

fn parse_key_value_pair(line: &str) -> Result<(&str, &str), ConfigError> {
    match line.split_once('=') {
        Some((key, value)) => Ok((key, value)),
        _ => {
            log::error!("Unable to parse key-value pair from string: {line}");

            Err(ConfigError::InvalidKeyValuePair)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_from_text(text: &'static str) -> Result<ConfigOperation, ConfigError> {
        let string_buffer = text.to_string();

        parse_config_operation(string_buffer.lines().take_while(|&line| !line.is_empty()))
    }

    fn unwrap_config_operation(
        config_operation: Result<ConfigOperation, ConfigError>,
    ) -> ConfigOperation {
        assert!(config_operation.is_ok());

        config_operation.unwrap()
    }

    #[test]
    fn empty_line() {
        assert!(matches!(
            parse_from_text("\n"),
            Err(ConfigError::InvalidOperation)
        ));
    }

    #[test]
    fn get() {
        const INPUT: &str = "get=1\n\n";

        assert!(matches!(
            unwrap_config_operation(parse_from_text(INPUT)),
            ConfigOperation::Get
        ));
    }

    #[test]
    fn set_parses_typed_operations() {
        const PUBLIC_KEY: &str = "0101010101010101010101010101010101010101010101010101010101010101";
        const INPUT: &str = "set=1\nlisten_port=51820\nfwmark=0\npublic_key=0101010101010101010101010101010101010101010101010101010101010101\nallowed_ip=192.0.2.1/32\n\n";

        assert_eq!(
            unwrap_config_operation(parse_from_text(INPUT)),
            ConfigOperation::Set(vec![
                Operation::ListenPort(51820),
                Operation::FwMark(None),
                Operation::Peer(PeerConfig {
                    public_key: PublicKey::from(parse_key(PUBLIC_KEY).unwrap()),
                    update_only: false,
                    allowed_ips: vec![("192.0.2.1".parse().unwrap(), 32)],
                    remove: false,
                    preshared_key: None,
                    replace_allowed_ips: false,
                    persistent_keepalive_interval: None,
                    protocol_version: None,
                    endpoint: None,
                }),
            ])
        );
    }

    #[test]
    fn invalid_operation() {
        assert!(matches!(
            parse_from_text("operation\n\n"),
            Err(ConfigError::InvalidOperation)
        ));
    }

    #[test]
    fn invalid_key_value() {
        assert!(matches!(
            parse_from_text("set=1\na\n\n"),
            Err(ConfigError::InvalidKeyValuePair)
        ));
    }

    #[test]
    fn invalid_value_fails_during_request_parsing() {
        assert!(matches!(
            parse_from_text("set=1\nlisten_port=51820\nfwmark=invalid\n\n"),
            Err(ConfigError::InvalidFwmark)
        ));
    }
}
