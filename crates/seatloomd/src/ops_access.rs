//! Release-declared operations roles for C-111 capability readback.
//!
//! The protected deployment config names the systemd unit that runs each
//! accepted role. Every readback binds the kernel peer credentials of the
//! caller to the current unit invocation, MainPID and MainPID start time, so
//! a plain UID, a Domain connection, a Host proxy or a reused connection from
//! an older role process cannot read the capability snapshot.

use std::sync::Arc;

use seatloom_domain_host::ControlPeer;
use serde::{Deserialize, Serialize};

use crate::anchor::SystemdManager;

pub const SYSTEM_CONTROL_ROLE: &str = "system-control";
pub const OPERATIONS_DIAGNOSTIC_ROLE: &str = "operations-diagnostic";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRoleDeclaration {
    pub role: String,
    pub unit: String,
    pub uid: u32,
}

impl ControlRoleDeclaration {
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(
            self.role.as_str(),
            SYSTEM_CONTROL_ROLE | OPERATIONS_DIAGNOSTIC_ROLE
        ) {
            return Err(format!(
                "control role {} is not declared by this release",
                self.role
            ));
        }
        if self.unit.is_empty()
            || self.unit.contains(char::is_whitespace)
            || self.unit.contains('/')
        {
            return Err("control role unit must be a plain systemd unit name".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleCheck {
    Allowed(String),
    Denied,
    Unavailable(String),
}

pub trait ControlRoleProof: Send + Sync {
    fn verify(&self, peer: &ControlPeer) -> RoleCheck;
}

#[derive(Debug, Default)]
pub struct DenyAllRoles;

impl ControlRoleProof for DenyAllRoles {
    fn verify(&self, _peer: &ControlPeer) -> RoleCheck {
        RoleCheck::Denied
    }
}

pub struct SystemdControlRoles {
    declarations: Vec<ControlRoleDeclaration>,
    systemd: Arc<dyn SystemdManager>,
}

impl SystemdControlRoles {
    pub fn new(
        declarations: Vec<ControlRoleDeclaration>,
        systemd: Arc<dyn SystemdManager>,
    ) -> Self {
        Self {
            declarations,
            systemd,
        }
    }
}

impl ControlRoleProof for SystemdControlRoles {
    fn verify(&self, peer: &ControlPeer) -> RoleCheck {
        if self.declarations.is_empty() {
            return RoleCheck::Denied;
        }
        let mut unavailable = None;
        for declaration in &self.declarations {
            if declaration.uid != peer.uid {
                continue;
            }
            let snapshot = match self.systemd.unit_snapshot(None, &declaration.unit) {
                Ok(Some(snapshot)) => snapshot,
                Ok(None) => continue,
                Err(_) => {
                    unavailable = Some("role_authority".to_string());
                    continue;
                }
            };
            if snapshot.load_state == "loaded"
                && snapshot.active_state == "active"
                && snapshot.main_pid == Some(peer.pid)
                && snapshot.main_pid_start_time == Some(peer.start_time)
                && snapshot
                    .invocation_id
                    .as_deref()
                    .is_some_and(|id| !id.is_empty())
            {
                return RoleCheck::Allowed(declaration.role.clone());
            }
        }
        match unavailable {
            Some(stage) => RoleCheck::Unavailable(stage),
            None => RoleCheck::Denied,
        }
    }
}

pub fn is_operations_role(role: Option<&str>) -> bool {
    matches!(
        role,
        Some(SYSTEM_CONTROL_ROLE) | Some(OPERATIONS_DIAGNOSTIC_ROLE)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchor::{InstalledTemplate, StartUnitError, UnitSnapshot};
    use seatloom_domain_host::launch::ControlChannel;

    struct StaticSystemd {
        snapshot: Result<Option<UnitSnapshot>, String>,
    }

    impl SystemdManager for StaticSystemd {
        fn manager_owner(&self) -> Result<String, String> {
            Ok("owner".to_string())
        }

        fn systemd_version(&self, _owner: Option<&str>) -> Result<u32, String> {
            Ok(255)
        }

        fn start_unit_fail(
            &self,
            _owner: Option<&str>,
            _unit: &str,
        ) -> Result<String, StartUnitError> {
            Err(StartUnitError::Refused("not used".to_string()))
        }

        fn unit_snapshot(
            &self,
            _owner: Option<&str>,
            _unit: &str,
        ) -> Result<Option<UnitSnapshot>, String> {
            self.snapshot.clone()
        }

        fn list_units(&self, _owner: Option<&str>) -> Result<Vec<UnitSnapshot>, String> {
            Ok(Vec::new())
        }

        fn template_installation(
            &self,
            _owner: Option<&str>,
            _template: &str,
        ) -> Result<Option<InstalledTemplate>, String> {
            Ok(None)
        }
    }

    fn unit_snapshot(pid: u32, start_time: u64) -> UnitSnapshot {
        UnitSnapshot {
            unit: "seatloom-ops.service".to_string(),
            load_state: "loaded".to_string(),
            active_state: "active".to_string(),
            sub_state: "running".to_string(),
            invocation_id: Some("inv-1".to_string()),
            main_pid: Some(pid),
            main_pid_start_time: Some(start_time),
            job_id: None,
            job_type: None,
            job_path: None,
            fragment_path: None,
            drop_in_paths: Vec::new(),
            exec_start: None,
            services: None,
            dependencies: None,
        }
    }

    fn peer(channel: ControlChannel, pid: u32, start_time: u64, uid: u32) -> ControlPeer {
        ControlPeer {
            channel,
            pid,
            start_time,
            uid,
        }
    }

    fn declaration(role: &str) -> ControlRoleDeclaration {
        ControlRoleDeclaration {
            role: role.to_string(),
            unit: "seatloom-ops.service".to_string(),
            uid: 0,
        }
    }

    #[test]
    fn systemd_role_binds_current_unit_process() {
        let roles = SystemdControlRoles::new(
            vec![declaration(OPERATIONS_DIAGNOSTIC_ROLE)],
            Arc::new(StaticSystemd {
                snapshot: Ok(Some(unit_snapshot(42, 100))),
            }),
        );
        assert_eq!(
            roles.verify(&peer(ControlChannel::Supervisor, 42, 100, 0)),
            RoleCheck::Allowed(OPERATIONS_DIAGNOSTIC_ROLE.to_string())
        );
    }

    #[test]
    fn systemd_role_rejects_reused_or_stale_processes() {
        let roles = SystemdControlRoles::new(
            vec![declaration(SYSTEM_CONTROL_ROLE)],
            Arc::new(StaticSystemd {
                snapshot: Ok(Some(unit_snapshot(42, 100))),
            }),
        );
        assert_eq!(
            roles.verify(&peer(ControlChannel::Supervisor, 42, 100, 1)),
            RoleCheck::Denied
        );
        assert_eq!(
            roles.verify(&peer(ControlChannel::Supervisor, 43, 100, 0)),
            RoleCheck::Denied
        );
        assert_eq!(
            roles.verify(&peer(ControlChannel::Supervisor, 42, 101, 0)),
            RoleCheck::Denied
        );
    }

    #[test]
    fn systemd_role_rejects_inactive_or_restarted_units() {
        let inactive = SystemdControlRoles::new(
            vec![declaration(SYSTEM_CONTROL_ROLE)],
            Arc::new(StaticSystemd {
                snapshot: Ok(Some(UnitSnapshot {
                    active_state: "inactive".to_string(),
                    ..unit_snapshot(42, 100)
                })),
            }),
        );
        assert_eq!(
            inactive.verify(&peer(ControlChannel::Supervisor, 42, 100, 0)),
            RoleCheck::Denied
        );

        let missing_invocation = SystemdControlRoles::new(
            vec![declaration(SYSTEM_CONTROL_ROLE)],
            Arc::new(StaticSystemd {
                snapshot: Ok(Some(UnitSnapshot {
                    invocation_id: None,
                    ..unit_snapshot(42, 100)
                })),
            }),
        );
        assert_eq!(
            missing_invocation.verify(&peer(ControlChannel::Supervisor, 42, 100, 0)),
            RoleCheck::Denied
        );
    }

    #[test]
    fn systemd_role_reports_unavailable_authority() {
        let unavailable = SystemdControlRoles::new(
            vec![declaration(SYSTEM_CONTROL_ROLE)],
            Arc::new(StaticSystemd {
                snapshot: Err("systemd bus unavailable".to_string()),
            }),
        );
        assert_eq!(
            unavailable.verify(&peer(ControlChannel::Supervisor, 42, 100, 0)),
            RoleCheck::Unavailable("role_authority".to_string())
        );

        let undeclared = SystemdControlRoles::new(
            Vec::new(),
            Arc::new(StaticSystemd {
                snapshot: Ok(Some(unit_snapshot(42, 100))),
            }),
        );
        assert_eq!(
            undeclared.verify(&peer(ControlChannel::Supervisor, 42, 100, 0)),
            RoleCheck::Denied
        );
    }

    #[test]
    fn declarations_reject_unknown_roles_and_unsafe_units() {
        assert!(ControlRoleDeclaration {
            role: "system-control".to_string(),
            unit: "seatloom-ops.service".to_string(),
            uid: 0,
        }
        .validate()
        .is_ok());
        assert!(ControlRoleDeclaration {
            role: "plain-user".to_string(),
            unit: "seatloom-ops.service".to_string(),
            uid: 0,
        }
        .validate()
        .is_err());
        assert!(ControlRoleDeclaration {
            role: "operations-diagnostic".to_string(),
            unit: "../seatloom-ops.service".to_string(),
            uid: 0,
        }
        .validate()
        .is_err());
    }
}
