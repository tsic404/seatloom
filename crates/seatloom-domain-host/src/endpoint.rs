use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::generation::EndpointRef;

/// Application-facing protocol terminated by the domain host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Wayland,
    X11,
}

impl Protocol {
    pub const ALL: [Protocol; 2] = [Protocol::Wayland, Protocol::X11];

    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Wayland => "wayland",
            Protocol::X11 => "x11",
        }
    }
}

/// Publication state of one protocol endpoint. Addresses exist only in
/// `ready`; every other state carries a stable reason code instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointState {
    Preparing,
    Ready,
    Unavailable,
    Retired,
}

impl EndpointState {
    pub fn as_str(self) -> &'static str {
        match self {
            EndpointState::Preparing => "preparing",
            EndpointState::Ready => "ready",
            EndpointState::Unavailable => "unavailable",
            EndpointState::Retired => "retired",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EndpointError {
    #[error("endpoint address is invalid")]
    InvalidAddress,
    #[error("endpoint is missing a stable reason code")]
    MissingReason,
    #[error("reason code is invalid")]
    InvalidReason,
    #[error("a ready endpoint must not carry a reason code")]
    UnexpectedReason,
    #[error("only a ready endpoint publishes an address")]
    AddressNotPublished,
    #[error("an X11 endpoint requires a restricted xauthority path")]
    MissingXauthority,
    #[error("a Wayland endpoint must not publish an xauthority path")]
    UnexpectedXauthority,
    #[error("a ready endpoint requires an address")]
    MissingAddress,
    #[error("duplicate endpoint for protocol {0}")]
    DuplicateProtocol(&'static str),
    #[error("duplicate endpoint reference")]
    DuplicateRef,
    #[error("managed domains must report both Wayland and X11")]
    MissingProtocol(&'static str),
}

/// One protocol endpoint in the private host view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub endpoint: EndpointRef,
    pub protocol: Protocol,
    pub state: EndpointState,
    pub reason: Option<String>,
    pub address: Option<String>,
    pub xauthority_path: Option<String>,
}

impl Endpoint {
    pub fn preparing(protocol: Protocol) -> Self {
        Self::preparing_with_reason(protocol, "starting")
    }

    pub fn preparing_with_reason(protocol: Protocol, reason: impl Into<String>) -> Self {
        Endpoint {
            endpoint: EndpointRef::random(),
            protocol,
            state: EndpointState::Preparing,
            reason: Some(reason.into()),
            address: None,
            xauthority_path: None,
        }
    }

    pub fn ready_wayland(address: impl Into<String>) -> Result<Self, EndpointError> {
        let endpoint = Endpoint {
            endpoint: EndpointRef::random(),
            protocol: Protocol::Wayland,
            state: EndpointState::Ready,
            reason: None,
            address: Some(address.into()),
            xauthority_path: None,
        };
        endpoint.validate()?;
        Ok(endpoint)
    }

    pub fn ready_x11(
        display: impl Into<String>,
        xauthority_path: impl Into<String>,
    ) -> Result<Self, EndpointError> {
        let endpoint = Endpoint {
            endpoint: EndpointRef::random(),
            protocol: Protocol::X11,
            state: EndpointState::Ready,
            reason: None,
            address: Some(display.into()),
            xauthority_path: Some(xauthority_path.into()),
        };
        endpoint.validate()?;
        Ok(endpoint)
    }

    pub fn unavailable(protocol: Protocol, reason: impl Into<String>) -> Self {
        Endpoint {
            endpoint: EndpointRef::random(),
            protocol,
            state: EndpointState::Unavailable,
            reason: Some(reason.into()),
            address: None,
            xauthority_path: None,
        }
    }

    pub fn retired(protocol: Protocol, reason: impl Into<String>) -> Self {
        Endpoint {
            endpoint: EndpointRef::random(),
            protocol,
            state: EndpointState::Retired,
            reason: Some(reason.into()),
            address: None,
            xauthority_path: None,
        }
    }

    pub fn with_endpoint(mut self, endpoint: EndpointRef) -> Self {
        self.endpoint = endpoint;
        self
    }

    pub fn validate(&self) -> Result<(), EndpointError> {
        let is_ready = self.state == EndpointState::Ready;
        match self.state {
            EndpointState::Preparing => {
                let Some(reason) = &self.reason else {
                    return Err(EndpointError::MissingReason);
                };
                validate_reason(reason)?;
            }
            EndpointState::Ready => {
                if self.reason.is_some() {
                    return Err(EndpointError::UnexpectedReason);
                }
            }
            EndpointState::Unavailable | EndpointState::Retired => match &self.reason {
                Some(reason) => validate_reason(reason)?,
                None => return Err(EndpointError::MissingReason),
            },
        }
        if !is_ready && (self.address.is_some() || self.xauthority_path.is_some()) {
            return Err(EndpointError::AddressNotPublished);
        }
        if is_ready {
            let Some(address) = &self.address else {
                return Err(EndpointError::MissingAddress);
            };
            validate_address(self.protocol, address)?;
        }
        match self.protocol {
            Protocol::Wayland => {
                if self.xauthority_path.is_some() {
                    return Err(EndpointError::UnexpectedXauthority);
                }
            }
            Protocol::X11 => {
                if is_ready {
                    let Some(path) = &self.xauthority_path else {
                        return Err(EndpointError::MissingXauthority);
                    };
                    validate_xauthority(path)?;
                }
            }
        }
        Ok(())
    }

    /// Project to what an authorized session consumer may read: only a ready
    /// endpoint carries its address, and only X11 carries the authority file.
    pub fn public(&self) -> PublicEndpoint {
        let ready = self.state == EndpointState::Ready;
        PublicEndpoint {
            endpoint: self.endpoint,
            protocol: self.protocol,
            state: self.state,
            reason: self.reason.clone(),
            address: if ready { self.address.clone() } else { None },
            xauthority_path: if ready {
                self.xauthority_path.clone()
            } else {
                None
            },
        }
    }
}

/// Endpoint view published to an authorized session launcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicEndpoint {
    pub endpoint: EndpointRef,
    pub protocol: Protocol,
    pub state: EndpointState,
    pub reason: Option<String>,
    pub address: Option<String>,
    pub xauthority_path: Option<String>,
}

fn validate_reason(reason: &str) -> Result<(), EndpointError> {
    let valid = !reason.is_empty()
        && reason.len() <= 64
        && reason
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if valid {
        Ok(())
    } else {
        Err(EndpointError::InvalidReason)
    }
}

fn validate_address(protocol: Protocol, address: &str) -> Result<(), EndpointError> {
    if address.is_empty()
        || address.len() > 256
        || address.contains('\0')
        || address.chars().any(char::is_control)
    {
        return Err(EndpointError::InvalidAddress);
    }
    match protocol {
        // Wayland displays are socket names or absolute socket paths inside
        // the login runtime directory; a listener reachable over the network
        // would make the endpoint cross-login.
        Protocol::Wayland => {
            if address.contains("tcp") || address.contains(':') {
                return Err(EndpointError::InvalidAddress);
            }
        }
        // X11 stays on the in-domain unix socket: either ":N" or "unix:N".
        Protocol::X11 => {
            let local = address.starts_with(':')
                || address.strip_prefix("unix:").is_some_and(|rest| {
                    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
                });
            if !local {
                return Err(EndpointError::InvalidAddress);
            }
        }
    }
    Ok(())
}

fn validate_xauthority(path: &str) -> Result<(), EndpointError> {
    if !path.starts_with('/')
        || path.len() > 256
        || path.contains('\0')
        || path.chars().any(char::is_control)
    {
        return Err(EndpointError::InvalidAddress);
    }
    Ok(())
}

/// Ordered endpoint set with at most one entry per protocol. A managed domain
/// reports both protocols; an unavailable protocol is explicit rather than
/// omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSet {
    endpoints: Vec<Endpoint>,
}

impl EndpointSet {
    pub fn preparing() -> Self {
        EndpointSet {
            endpoints: vec![
                Endpoint::preparing(Protocol::Wayland),
                Endpoint::preparing(Protocol::X11),
            ],
        }
    }

    pub fn new(endpoints: Vec<Endpoint>) -> Result<Self, EndpointError> {
        let mut seen = HashSet::new();
        let mut refs = HashSet::new();
        for endpoint in &endpoints {
            endpoint.validate()?;
            if !seen.insert(endpoint.protocol) {
                return Err(EndpointError::DuplicateProtocol(endpoint.protocol.as_str()));
            }
            if !refs.insert(endpoint.endpoint) {
                return Err(EndpointError::DuplicateRef);
            }
        }
        for protocol in Protocol::ALL {
            if !seen.contains(&protocol) {
                return Err(EndpointError::MissingProtocol(protocol.as_str()));
            }
        }
        Ok(EndpointSet { endpoints })
    }

    pub fn endpoints(&self) -> &[Endpoint] {
        &self.endpoints
    }

    pub fn get(&self, protocol: Protocol) -> Option<&Endpoint> {
        self.endpoints
            .iter()
            .find(|endpoint| endpoint.protocol == protocol)
    }

    pub fn get_by_ref(&self, endpoint: EndpointRef) -> Option<&Endpoint> {
        self.endpoints
            .iter()
            .find(|candidate| candidate.endpoint == endpoint)
    }

    pub fn ready_protocols(&self) -> Vec<Protocol> {
        self.endpoints
            .iter()
            .filter(|endpoint| endpoint.state == EndpointState::Ready)
            .map(|endpoint| endpoint.protocol)
            .collect()
    }

    pub fn has_ready_endpoint(&self) -> bool {
        self.endpoints
            .iter()
            .any(|endpoint| endpoint.state == EndpointState::Ready)
    }

    pub fn public(&self) -> Vec<PublicEndpoint> {
        self.endpoints.iter().map(Endpoint::public).collect()
    }

    pub fn retired(reason: &str) -> Self {
        EndpointSet {
            endpoints: Protocol::ALL
                .into_iter()
                .map(|protocol| Endpoint::retired(protocol, reason))
                .collect(),
        }
    }

    /// Retire the same endpoint instances, keeping their references so old
    /// launch associations can be identified as belonging to the retired set.
    pub fn retire_instances(&self, reason: &str) -> Self {
        EndpointSet {
            endpoints: self
                .endpoints
                .iter()
                .map(|endpoint| {
                    Endpoint::retired(endpoint.protocol, reason).with_endpoint(endpoint.endpoint)
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_wayland_publishes_only_address() {
        let endpoint = Endpoint::ready_wayland("wayland-0").expect("valid");
        let endpoint_ref = endpoint.endpoint;
        let public = endpoint.public();
        assert_eq!(public.endpoint, endpoint_ref);
        assert_eq!(public.address.as_deref(), Some("wayland-0"));
        assert!(public.xauthority_path.is_none());
    }

    #[test]
    fn ready_x11_requires_xauthority_path() {
        let endpoint = Endpoint::ready_x11(":1", "/run/user/1000/luwe/xauthority").expect("valid");
        let public = endpoint.public();
        assert_eq!(public.address.as_deref(), Some(":1"));
        assert_eq!(
            public.xauthority_path.as_deref(),
            Some("/run/user/1000/luwe/xauthority")
        );
        assert!(Endpoint::ready_x11(":1", "relative-file").is_err());
    }

    #[test]
    fn non_ready_states_never_publish_an_address() {
        for state in [
            EndpointState::Preparing,
            EndpointState::Unavailable,
            EndpointState::Retired,
        ] {
            let endpoint = Endpoint {
                endpoint: EndpointRef::random(),
                protocol: Protocol::Wayland,
                state,
                reason: if state == EndpointState::Preparing {
                    Some("starting".to_string())
                } else {
                    Some("closed".to_string())
                },
                address: Some("wayland-0".to_string()),
                xauthority_path: None,
            };
            assert!(matches!(
                endpoint.validate(),
                Err(EndpointError::AddressNotPublished)
            ));
            assert!(endpoint.public().address.is_none());
        }
    }

    #[test]
    fn network_facing_addresses_are_rejected() {
        assert!(Endpoint::ready_wayland("tcp:5999").is_err());
        assert!(Endpoint::ready_x11("desktop.example:0", "/run/xauth").is_err());
        assert!(Endpoint::ready_x11("unix:1", "/run/xauth").is_ok());
    }

    #[test]
    fn managed_set_reports_both_protocols_once() {
        let set = EndpointSet::preparing();
        assert!(!set.has_ready_endpoint());
        let duplicate = vec![
            Endpoint::preparing(Protocol::Wayland),
            Endpoint::preparing(Protocol::Wayland),
        ];
        assert!(matches!(
            EndpointSet::new(duplicate),
            Err(EndpointError::DuplicateProtocol("wayland"))
        ));
        let missing = vec![Endpoint::preparing(Protocol::Wayland)];
        assert!(matches!(
            EndpointSet::new(missing),
            Err(EndpointError::MissingProtocol("x11"))
        ));
    }

    #[test]
    fn unavailable_requires_stable_reason_code() {
        let bad = Endpoint::unavailable(Protocol::X11, "X server failed: :0");
        assert!(matches!(bad.validate(), Err(EndpointError::InvalidReason)));
        let good = Endpoint::unavailable(Protocol::X11, "xserver_unavailable");
        assert!(good.validate().is_ok());
        assert!(good.public().address.is_none());
    }

    #[test]
    fn preparing_requires_a_stable_reason() {
        let mut preparing = Endpoint::preparing(Protocol::Wayland);
        assert_eq!(preparing.reason.as_deref(), Some("starting"));
        preparing.reason = None;
        assert!(matches!(
            preparing.validate(),
            Err(EndpointError::MissingReason)
        ));
        let bad = Endpoint::preparing_with_reason(Protocol::X11, "not a code");
        assert!(matches!(bad.validate(), Err(EndpointError::InvalidReason)));
    }
}
