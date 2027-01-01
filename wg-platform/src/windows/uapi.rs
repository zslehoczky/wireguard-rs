use std::io::{self, Cursor};

use wg_traits::uapi::{BindUAPI, PlatformUAPI};

pub struct WindowsUAPI;

pub struct WindowsUAPIBind;

impl BindUAPI for WindowsUAPIBind {
    type Stream = Cursor<Vec<u8>>;
    type Error = io::Error;

    fn connect(&self) -> Result<Self::Stream, Self::Error> {
        unimplemented!()
    }
}

impl PlatformUAPI for WindowsUAPI {
    type Error = io::Error;
    type Bind = WindowsUAPIBind;

    fn bind(_name: &str) -> Result<Self::Bind, Self::Error> {
        unimplemented!()
    }
}
