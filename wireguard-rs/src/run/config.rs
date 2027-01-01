use crate::run::error::ErrorReason;

use std::env;

pub struct Config {
    pub name: String,
    #[cfg(unix)]
    pub drop_privileges: bool,
    #[cfg(unix)]
    pub foreground: bool,
}

impl Config {
    pub fn from_args(mut args: env::Args) -> Result<Config, ErrorReason> {
        let mut name = None;
        #[cfg(unix)]
        let mut drop_privileges = true;
        #[cfg(unix)]
        let mut foreground = false;

        // skip path (argv[0])
        args.next();
        for arg in args {
            match arg.as_str() {
                #[cfg(unix)]
                "--foreground" | "-f" => {
                    foreground = true;
                }
                #[cfg(unix)]
                "--disable-drop-privileges" => {
                    drop_privileges = false;
                }
                dev => name = Some(dev.to_owned()),
            }
        }

        let name = name.ok_or(ErrorReason::NoDeviceNameSupplied)?;

        Ok(Config {
            name,
            #[cfg(unix)]
            drop_privileges,
            #[cfg(unix)]
            foreground,
        })
    }
}
