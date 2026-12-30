use super::fd::Fd;

use libc::IFNAMSIZ;
use std::{fmt, io, mem};

use crate::tun_io::{self, TunRsReader, TunRsWriter};
use wg_traits::tun::{PlatformTun, Status, Tun};

#[derive(Debug)]
pub enum MacosTunError {
    InvalidName,
    Tun(io::Error),
    TunStatusError(StatusError),
}

impl fmt::Display for MacosTunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use MacosTunError::*;
        match self {
            InvalidName => write!(f, "Interface name must be utun[0-9]*"),
            Tun(err) => write!(f, "failed to create TUN device: {}", err),
            TunStatusError(err) => write!(f, "failed to create tunnel status reader: {}", err),
        }
    }
}

impl std::error::Error for MacosTunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            MacosTunError::Tun(err) => Some(err),
            MacosTunError::TunStatusError(err) => Some(err),
            MacosTunError::InvalidName => None,
        }
    }
}

impl From<StatusError> for MacosTunError {
    fn from(err: StatusError) -> Self {
        Self::TunStatusError(err)
    }
}

#[derive(Debug)]
pub enum StatusError {
    GetInterfaceIndex(io::Error),
    Open(io::Error),
    Read(io::Error),
}

impl StatusError {
    fn last_os_error(kind: impl Fn(io::Error) -> Self) -> Self {
        kind(io::Error::last_os_error())
    }
}

impl fmt::Display for StatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use StatusError::*;
        match self {
            GetInterfaceIndex(err) => {
                write!(f, "failed to get interface index: {}", err)
            }
            Open(err) => {
                write!(f, "failed to open route socket: {}", err)
            }
            Read(err) => {
                write!(f, "failed to read from route socket: {}", err)
            }
        }
    }
}

impl std::error::Error for StatusError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StatusError::GetInterfaceIndex(err)
            | StatusError::Open(err)
            | StatusError::Read(err) => Some(err),
        }
    }
}

pub struct MacosTun {}
pub type MacosTunReader = TunRsReader;
pub type MacosTunWriter = TunRsWriter;

pub struct MacosTunStatus {
    interface_index: u32,
    route_socket: Fd,
}

impl MacosTunStatus {
    fn new(interface_name: [u8; libc::IFNAMSIZ]) -> Result<Self, StatusError> {
        let interface_index = unsafe { libc::if_nametoindex(interface_name.as_ptr() as _) };
        if interface_index == 0 {
            return Err(StatusError::last_os_error(StatusError::GetInterfaceIndex));
        }
        let route_socket_fd =
            unsafe { libc::socket(libc::AF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
        if route_socket_fd < 0 {
            return Err(StatusError::last_os_error(StatusError::Open));
        }
        let route_socket = Fd::new(route_socket_fd);

        Ok(Self {
            interface_index,
            route_socket,
        })
    }
}
impl MacosTunStatus {
    pub fn event(&mut self) -> Result<wg_traits::tun::TunEvent, StatusError> {
        let mut buffer = vec![0u8; 2048];
        loop {
            // read from route socket
            let bytes_read = match self.route_socket.read(&mut buffer) {
                Ok(bytes_read) => bytes_read,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => break Err(StatusError::Read(err)),
            };

            // cast into libc::if_msghdr
            if bytes_read < mem::size_of::<libc::if_msghdr>() {
                continue;
            }
            let if_msg: &libc::if_msghdr = unsafe { &*(buffer.as_ptr() as *const libc::if_msghdr) };

            // ignore events not related to the interface
            match if_msg {
                msg if msg.ifm_type != libc::RTM_IFINFO as u8 => continue,
                msg if msg.ifm_index as u32 != self.interface_index => continue,
                msg if msg.ifm_flags & libc::IFF_UP == 0 => {
                    break Ok(wg_traits::tun::TunEvent::Down);
                }
                msg => break Ok(wg_traits::tun::TunEvent::Up(msg.ifm_data.ifi_mtu as usize)),
            }
        }
    }
}

impl MacosTun {
    pub fn create(
        name: &str,
    ) -> Result<(Vec<MacosTunReader>, MacosTunWriter, MacosTunStatus), MacosTunError> {
        if name.len() >= IFNAMSIZ {
            return Err(MacosTunError::InvalidName);
        }
        let name_index: u32 = name
            .strip_prefix("utun")
            .and_then(|index| index.parse().ok())
            .ok_or(MacosTunError::InvalidName)?;

        name_index
            .checked_add(1)
            .ok_or(MacosTunError::InvalidName)?;

        let device = tun_io::create_device(name).map_err(MacosTunError::Tun)?;
        let mut interface_name = [0u8; libc::IFNAMSIZ];
        interface_name[..name.len()].copy_from_slice(name.as_bytes());

        Ok((
            vec![TunRsReader::new(device.clone())],
            TunRsWriter::new(device),
            MacosTunStatus::new(interface_name)?,
        ))
    }
}

// Trait implementations

impl Status for MacosTunStatus {
    type Error = StatusError;

    fn event(&mut self) -> Result<wg_traits::tun::TunEvent, Self::Error> {
        self.event()
    }
}

impl Tun for MacosTun {
    type Writer = MacosTunWriter;
    type Reader = MacosTunReader;
    type Error = MacosTunError;
}

impl PlatformTun for MacosTun {
    type Status = MacosTunStatus;

    fn create(name: &str) -> Result<(Vec<Self::Reader>, Self::Writer, Self::Status), Self::Error> {
        MacosTun::create(name)
    }
}
