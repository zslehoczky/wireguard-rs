use std::io;
use std::net::SocketAddr;

use wg_traits::Endpoint;
use wg_traits::udp::{Owner, PlatformUDP, Reader, UDP, Writer};

pub struct WindowsUDP;

pub struct WindowsEndpoint;

pub struct WindowsUDPReader;

pub struct WindowsUDPWriter;

pub struct WindowsOwner;

impl Endpoint for WindowsEndpoint {
    fn from_address(_addr: SocketAddr) -> Self {
        unimplemented!()
    }

    fn to_address(&self) -> SocketAddr {
        unimplemented!()
    }

    fn clear_src(&mut self) {
        unimplemented!()
    }
}

impl Reader<WindowsEndpoint> for WindowsUDPReader {
    type Error = io::Error;

    fn read(&self, _buf: &mut [u8]) -> Result<(usize, WindowsEndpoint), Self::Error> {
        unimplemented!()
    }
}

impl Writer<WindowsEndpoint> for WindowsUDPWriter {
    type Error = io::Error;

    fn write(&self, _buf: &[u8], _dst: &mut WindowsEndpoint) -> Result<(), Self::Error> {
        unimplemented!()
    }
}

impl UDP for WindowsUDP {
    type Error = io::Error;
    type Endpoint = WindowsEndpoint;
    type Writer = WindowsUDPWriter;
    type Reader = WindowsUDPReader;
}

impl Owner for WindowsOwner {
    type Error = io::Error;

    fn get_port(&self) -> u16 {
        unimplemented!()
    }

    fn set_fwmark(&mut self, _value: Option<u32>) -> Result<(), Self::Error> {
        unimplemented!()
    }
}

impl PlatformUDP for WindowsUDP {
    type Owner = WindowsOwner;

    fn bind(_port: u16) -> Result<(Vec<Self::Reader>, Self::Writer, Self::Owner), Self::Error> {
        unimplemented!()
    }
}
