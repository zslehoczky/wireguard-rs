use std::io;

use wg_traits::tun::{PlatformTun, Reader, Status, Tun, TunEvent, Writer};

pub struct WindowsTun;

pub struct WindowsTunReader;

pub struct WindowsTunWriter;

pub struct WindowsTunStatus;

impl Reader for WindowsTunReader {
    type Error = io::Error;

    fn read(&self, _buf: &mut [u8], _offset: usize) -> Result<usize, Self::Error> {
        unimplemented!()
    }
}

impl Writer for WindowsTunWriter {
    type Error = io::Error;

    fn write(&self, _src: &[u8]) -> Result<(), Self::Error> {
        unimplemented!()
    }
}

impl Status for WindowsTunStatus {
    type Error = io::Error;

    fn event(&mut self) -> Result<TunEvent, Self::Error> {
        unimplemented!()
    }
}

impl Tun for WindowsTun {
    type Writer = WindowsTunWriter;
    type Reader = WindowsTunReader;
    type Error = io::Error;
}

impl PlatformTun for WindowsTun {
    type Status = WindowsTunStatus;

    fn create(_name: &str) -> Result<(Vec<Self::Reader>, Self::Writer, Self::Status), Self::Error> {
        unimplemented!()
    }
}
