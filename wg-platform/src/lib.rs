// Platform-specific implementations

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
compile_error!("wg-platform supports Linux, macOS, and Windows targets only");

#[cfg(target_os = "macos")]
mod macos {
    pub mod fd;
    pub mod tun;
    pub mod udp;
}

#[cfg(target_os = "linux")]
mod linux {
    pub mod tun;
    pub mod udp;
}

#[cfg(unix)]
mod unix;

#[cfg(target_os = "windows")]
mod windows {
    pub mod tun;
    pub mod uapi;
    pub mod udp;
}

// Dummy implementations for testing
#[cfg(feature = "dummy")]
pub mod dummy;

// Export the platform-specific types with unified names
#[cfg(target_os = "macos")]
pub use macos::tun::MacosTun as Tun;

#[cfg(target_os = "macos")]
pub use macos::udp::MacosUDP as UDP;

#[cfg(target_os = "linux")]
pub use linux::tun::LinuxTun as Tun;

#[cfg(target_os = "linux")]
pub use linux::udp::LinuxUDP as UDP;

#[cfg(target_os = "windows")]
pub use windows::tun::WindowsTun as Tun;

#[cfg(target_os = "windows")]
pub use windows::udp::WindowsUDP as UDP;

#[cfg(unix)]
pub use unix::uapi::UnixUAPI as UAPI;

#[cfg(target_os = "windows")]
pub use windows::uapi::WindowsUAPI as UAPI;
