//! Manager-run publisher and revoker for the daemon listener proof.
//!
//! The socket unit runs this helper from ExecStartPost after the fixed
//! seatloomd-logind.sock node is bound and from ExecStopPost after stopping.
//! The kernel socket table binds the node identity to the listening object and
//! the publisher proves the manager currently holds that exact object, so
//! publishing does not depend on the manager passing its descriptor (systemd
//! passes socket descriptors to ExecStartPost only since 256 while the
//! supported floor is 255). When a descriptor is supplied it must be that
//! same listening object; revocation reclaims only the node named by the
//! current proof and leaves an unknown replacement intact.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use seatloom_logind::listener::{
    publish_listener_proof, reclaim_listener_endpoint, socket_listener_cookie,
    DelegateEndpointPolicy,
};
use seatloom_logind::trust::{resolve_account_gid, resolve_account_uid};
use seatloom_logind::wire::PROXY_ACCOUNT;

const LISTENER_NAME: &str = "logind-delegate";

fn main() {
    if let Err(reason) = run() {
        eprintln!("seatloom-listener-proof: {reason}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let uid = resolve_account_uid(PROXY_ACCOUNT)?;
    let gid = resolve_account_gid(PROXY_ACCOUNT)?;
    let policy = DelegateEndpointPolicy::frozen(uid, gid);
    match arguments.as_slice() {
        [command, invocation_id] if command == "publish" => {
            let listener = delivered_listener();
            publish_listener_proof(
                &policy,
                invocation_id,
                listener.as_ref().map(AsRawFd::as_raw_fd),
            )?;
            Ok(())
        }
        [command, invocation_id] if command == "revoke" => {
            reclaim_listener_endpoint(&policy, invocation_id)
        }
        _ => Err(
            "usage: seatloom-listener-proof publish <InvocationID> | revoke <InvocationID>"
                .to_string(),
        ),
    }
}

fn delivered_listener() -> Option<OwnedFd> {
    let listen_pid = std::env::var("LISTEN_PID").unwrap_or_default();
    if listen_pid != std::process::id().to_string() {
        return None;
    }
    if std::env::var("LISTEN_FDS").unwrap_or_default() != "1" {
        return None;
    }
    let names = std::env::var("LISTEN_FDNAMES").unwrap_or_default();
    if names != LISTENER_NAME {
        eprintln!(
            "seatloom-listener-proof: ignoring a descriptor named {names:?}, not {LISTENER_NAME:?}"
        );
        return None;
    }
    // Validate before taking ownership so an unusable descriptor is not closed.
    let fd_number = 3;
    match socket_listener_cookie(fd_number) {
        Ok(_) => {
            // SAFETY: fd 3 is the manager-provided socket descriptor in this process.
            Some(unsafe { OwnedFd::from_raw_fd(fd_number) })
        }
        Err(reason) => {
            eprintln!("seatloom-listener-proof: ignoring an unusable descriptor: {reason}");
            None
        }
    }
}
