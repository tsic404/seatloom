//! Fixed systemd entry for the single machine-wide Seatloom login proxy.
//!
//! The unit is socket-activated through `seatloom-logind.socket`; the proxy
//! refuses to start without a socket-activated `SOCK_SEQPACKET` listener and
//! without a provable current service generation.

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use seatloom_logind::proxy::{serve_listener, systemd_listen_fd, Proxy, ProxyConfig};
use seatloom_logind::systemd::DbusServiceManager;
use seatloom_logind::trust::{resolve_account_gid, resolve_account_uid, verify_runtime_directory};
use seatloom_logind::wire::{PROXY_ACCOUNT, PROXY_SOCKET_PATH};
use seatloom_logind::Diagnostics;

fn main() {
    if let Err(reason) = run() {
        eprintln!("seatloom-logind: {reason}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    if std::env::args().len() > 1 {
        return Err("seatloom-logind takes no arguments; entry is fixed by systemd".to_string());
    }
    let uid = resolve_account_uid(PROXY_ACCOUNT)?;
    let gid = resolve_account_gid(PROXY_ACCOUNT)?;
    if uid == 0 || gid == 0 {
        return Err(format!("{PROXY_ACCOUNT} must not be root"));
    }
    let euid = nix::unistd::geteuid().as_raw();
    let egid = nix::unistd::getegid().as_raw();
    if euid != uid || egid != gid {
        return Err(format!(
            "running as {euid}:{egid}, expected the fixed service account {uid}:{gid}"
        ));
    }
    let runtime = Path::new(PROXY_SOCKET_PATH)
        .parent()
        .ok_or_else(|| "fixed socket path has no parent".to_string())?;
    verify_runtime_directory(runtime)?;
    let listener = systemd_listen_fd()?;
    let metadata = std::fs::symlink_metadata(PROXY_SOCKET_PATH)
        .map_err(|err| format!("listen endpoint {PROXY_SOCKET_PATH}: {err}"))?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != uid
        || metadata.gid() != gid
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(format!(
            "listen endpoint {PROXY_SOCKET_PATH} does not match {}:{} 0600",
            uid, gid
        ));
    }
    let manager = Arc::new(DbusServiceManager::connect_system(Duration::from_secs(5))?);
    let proxy = Arc::new(Proxy::new(
        ProxyConfig::frozen(uid, gid),
        manager,
        Arc::new(Diagnostics::new()),
    ));
    proxy.verify_listen_generation()?;
    serve_listener(proxy, listener);
    Ok(())
}
