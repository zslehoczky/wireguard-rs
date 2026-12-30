use std::{io, sync::Arc};

use tun_rs::{DeviceBuilder, Layer, SyncDevice};
use wg_traits::tun::{Reader, Writer};

pub struct TunRsReader {
    device: Arc<SyncDevice>,
}

pub struct TunRsWriter {
    device: Arc<SyncDevice>,
}

pub fn create_device(name: &str) -> io::Result<Arc<SyncDevice>> {
    DeviceBuilder::new()
        .name(name)
        .layer(Layer::L3)
        .inherit_enable_state()
        .build_sync()
        .map(Arc::new)
}

impl TunRsReader {
    pub fn new(device: Arc<SyncDevice>) -> Self {
        Self { device }
    }
}

impl TunRsWriter {
    pub fn new(device: Arc<SyncDevice>) -> Self {
        Self { device }
    }
}

impl Reader for TunRsReader {
    type Error = io::Error;

    fn read(&self, buf: &mut [u8], offset: usize) -> Result<usize, Self::Error> {
        let packet = buf.get_mut(offset..).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN read offset exceeds buffer",
            )
        })?;
        self.device.recv(packet)
    }
}

impl Writer for TunRsWriter {
    type Error = io::Error;

    fn write(&self, src: &[u8]) -> Result<(), Self::Error> {
        let written = self.device.send(src)?;
        if written != src.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "incomplete TUN packet write",
            ));
        }
        Ok(())
    }
}
