use std::io::{self, BufWriter, Write};

use crate::uapi::{ConfigError, DeviceState, get::serialize};

pub enum Response {
    Get(DeviceState),
    Set(Status),
    Error(ConfigError),
}

pub enum Status {
    Success,
}

pub fn write_config_response<W: Write>(
    writer: &mut BufWriter<W>,
    response: Response,
) -> io::Result<()> {
    let (response, errno) = match response {
        Response::Get(state) => (serialize(state), 0),
        Response::Set(Status::Success) => (String::new(), 0),
        Response::Error(err) => {
            log::error!("Error during config operation: {err}");
            (String::new(), err.errno())
        }
    };

    writer.write_all(response.as_bytes())?;
    writer.write_all(format!("errno={errno}\n\n").as_bytes())?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_response(response: Response) -> String {
        let mut writer = BufWriter::new(Vec::new());
        write_config_response(&mut writer, response).unwrap();
        String::from_utf8(writer.into_inner().unwrap()).unwrap()
    }

    #[test]
    fn get_response_serializes_device_state() {
        let response = Response::Get(DeviceState {
            private_key: None,
            listen_port: Some(51820),
            fwmark: Some(42),
            peers: Vec::new(),
        });

        assert_eq!(
            write_response(response),
            "listen_port=51820\nfwmark=42\nerrno=0\n\n"
        );
    }

    #[test]
    fn set_success_response_serializes_errno_zero() {
        assert_eq!(
            write_response(Response::Set(Status::Success)),
            "errno=0\n\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn error_response_serializes_errno() {
        let error = ConfigError::InvalidOperation;
        let expected = format!("errno={}\n\n", error.errno());

        assert_eq!(write_response(Response::Error(error)), expected);
    }
}
