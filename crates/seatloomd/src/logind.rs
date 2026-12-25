//! Production logind D-Bus client for managed device sessions.
//!
//! C-R6-P requires each Seat's control connection to be an independent system
//! D-Bus connection. Every read, method call and signal is bound to the
//! current unique owner of `org.freedesktop.login1`; replies or signals from
//! another sender never fill in evidence, and calls always address the
//! resolved `org.freedesktop.login1.Session` object path rather than `self`,
//! `auto` or a guessed path.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde::de::DeserializeOwned;
use serde::Serialize;
use zbus::message::Type as MessageType;
use zbus::zvariant::{DynamicType, OwnedObjectPath, OwnedValue};
use zbus::{Connection, MatchRule, MessageStream};

pub const LOGIND_BUS_NAME: &str = "org.freedesktop.login1";
pub const LOGIND_MANAGER_PATH: &str = "/org/freedesktop/login1";
pub const LOGIND_MANAGER_IFACE: &str = "org.freedesktop.login1.Manager";
pub const LOGIND_SESSION_IFACE: &str = "org.freedesktop.login1.Session";
pub const LOGIND_SEAT_IFACE: &str = "org.freedesktop.login1.Seat";
pub const DBUS_NAME: &str = "org.freedesktop.DBus";
pub const DBUS_PATH: &str = "/org/freedesktop/DBus";
pub const DBUS_IFACE: &str = "org.freedesktop.DBus";
pub const PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";
const SYSTEMD_BUS_NAME: &str = "org.freedesktop.systemd1";
const SYSTEMD_MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";

#[derive(Debug, thiserror::Error)]
pub enum LogindError {
    #[error("logind bus error: {0}")]
    Bus(String),
    #[error("logind has no current owner")]
    NoOwner,
    #[error("logind response sender {actual:?} does not match owner {expected}")]
    OwnerMismatch {
        expected: String,
        actual: Option<String>,
    },
    #[error("logind call timed out")]
    Timeout,
    #[error("logind rejected the request: {0}")]
    Remote(String),
    #[error("logind protocol error: {0}")]
    Protocol(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogindSession {
    pub id: String,
    pub path: String,
    pub uid: u32,
    pub seat: String,
    pub seat_path: String,
    pub class: String,
    pub leader: u32,
    pub active: bool,
    pub vtnr: u32,
    pub state: String,
    pub session_type: String,
    pub controller: Option<String>,
    pub scope: String,
    pub timestamp_monotonic: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSession {
    pub id: String,
    pub path: String,
}

/// One entry from the current logind `ListSessions` directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogindSessionSummary {
    pub id: String,
    pub uid: u32,
    pub user_name: String,
    pub seat: String,
    pub path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseKind {
    Pause,
    Force,
    Gone,
}

#[derive(Debug)]
pub enum LogindEvent {
    OwnerChanged {
        new_owner: Option<String>,
        old_owner: Option<String>,
    },
    PauseDevice {
        sender: Option<String>,
        session_id: String,
        session_path: String,
        major: u32,
        minor: u32,
        kind: PauseKind,
        /// Monotonic arrival clock of the signal, so the cooperative pause
        /// budget also covers time spent queued before the worker ingests it.
        received_at: Instant,
    },
    ResumeDevice {
        sender: Option<String>,
        session_id: String,
        session_path: String,
        major: u32,
        minor: u32,
        fd: Option<OwnedFd>,
        paused: bool,
    },
    SessionChanged {
        sender: Option<String>,
        session_path: String,
        active: Option<bool>,
        seat: Option<(String, String)>,
    },
    SeatChanged {
        sender: Option<String>,
        seat_path: String,
        active_session: Option<ActiveSession>,
    },
    SeatNew {
        sender: Option<String>,
        manager_path: String,
        seat_path: String,
        seat_name: String,
    },
    SeatRemoved {
        sender: Option<String>,
        manager_path: String,
        seat_path: String,
        seat_name: String,
    },
    /// The authority event subscription ended. Consumers must seal the Seat
    /// instead of waiting for a signal that can no longer arrive.
    StreamEnded,
}

#[derive(Debug)]
pub struct TakeDevice {
    pub fd: OwnedFd,
    pub paused: bool,
}

struct LogindInner {
    connection: Mutex<Option<Connection>>,
    runtime: tokio::runtime::Runtime,
    call_timeout: Duration,
    address: Option<String>,
}

#[derive(Clone)]
pub struct LogindClient {
    inner: Arc<LogindInner>,
}

impl LogindClient {
    pub fn connect_system(call_timeout: Duration) -> Result<Self, LogindError> {
        Self::connect(None, call_timeout)
    }

    pub fn connect_address(address: &str, call_timeout: Duration) -> Result<Self, LogindError> {
        Self::connect(Some(address.to_string()), call_timeout)
    }

    fn connect(address: Option<String>, call_timeout: Duration) -> Result<Self, LogindError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|err| LogindError::Bus(format!("runtime: {err}")))?;
        let connection = runtime.block_on(async {
            let builder = match &address {
                Some(address) => zbus::connection::Builder::address(address.as_str())
                    .map_err(|err| LogindError::Bus(err.to_string()))?,
                None => zbus::connection::Builder::system()
                    .map_err(|err| LogindError::Bus(err.to_string()))?,
            };
            builder
                .build()
                .await
                .map_err(|err| LogindError::Bus(err.to_string()))
        })?;
        Ok(LogindClient {
            inner: Arc::new(LogindInner {
                connection: Mutex::new(Some(connection)),
                runtime,
                call_timeout,
                address,
            }),
        })
    }

    fn connection(&self) -> Result<Connection, LogindError> {
        self.inner
            .connection
            .lock()
            .expect("logind connection lock")
            .clone()
            .ok_or_else(|| LogindError::Bus("logind connection is closed".to_string()))
    }

    /// Close this connection on the current bus. Reconciliation uses this to
    /// prove the recorded control client is gone rather than relying on the
    /// logind owner or an fd being dropped elsewhere.
    pub fn disconnect(&self) {
        let connection = self
            .inner
            .connection
            .lock()
            .expect("logind connection lock")
            .take();
        if let Some(connection) = connection {
            self.inner.runtime.block_on(async {
                let _ = tokio::time::timeout(self.inner.call_timeout, connection.close()).await;
            });
        }
    }

    /// Open a fresh connection for a new generation. The previous connection
    /// is left to close with its `Arc`, releasing any control tied to it.
    pub fn reconnect(&self) -> Result<Self, LogindError> {
        Self::connect(self.inner.address.clone(), self.inner.call_timeout)
    }

    pub fn unique_name(&self) -> Option<String> {
        self.inner
            .connection
            .lock()
            .expect("logind connection lock")
            .as_ref()
            .and_then(|connection| connection.unique_name())
            .map(|name| name.to_string())
    }

    /// Read the systemd manager version through the current systemd owner.
    /// This is not a logind `Manager.Version` property; logind ships with
    /// systemd, so the future managed daemon entry can use this value when
    /// checking `DeploymentConfig::logind_version_min`.
    pub fn systemd_manager_version(&self) -> Result<u32, LogindError> {
        let connection = self.connection()?;
        self.block_on(async move {
            let owner_message = connection
                .call_method(
                    Some(DBUS_NAME),
                    DBUS_PATH,
                    Some(DBUS_IFACE),
                    "GetNameOwner",
                    &(SYSTEMD_BUS_NAME,),
                )
                .await
                .map_err(map_bus_error)?;
            verify_sender(&owner_message, DBUS_NAME)?;
            let owner: String = decode_body(&owner_message)?;
            if owner.is_empty() {
                return Err(LogindError::NoOwner);
            }
            let message = connection
                .call_method(
                    Some(owner.as_str()),
                    SYSTEMD_MANAGER_PATH,
                    Some(PROPERTIES_IFACE),
                    "Get",
                    &(SYSTEMD_MANAGER_IFACE, "Version"),
                )
                .await
                .map_err(map_bus_error)?;
            verify_sender(&message, &owner)?;
            let value: OwnedValue = decode_body(&message)?;
            let text = String::try_from(value)
                .map_err(|err| LogindError::Bus(format!("systemd Version property: {err}")))?;
            let digits: String = text.chars().take_while(|ch| ch.is_ascii_digit()).collect();
            digits
                .parse::<u32>()
                .map_err(|_| LogindError::Bus(format!("invalid systemd version {text:?}")))
        })
    }

    pub fn bus_id(&self) -> Result<String, LogindError> {
        let connection = self.connection()?;
        self.block_on(async {
            let message = connection
                .call_method(Some(DBUS_NAME), DBUS_PATH, Some(DBUS_IFACE), "GetId", &())
                .await
                .map_err(map_bus_error)?;
            verify_sender(&message, DBUS_NAME)?;
            decode_body(&message)
        })
    }

    pub fn name_has_owner(&self, name: &str) -> Result<bool, LogindError> {
        let name = name.to_string();
        let connection = self.connection()?;
        self.block_on(async move {
            let message = connection
                .call_method(
                    Some(DBUS_NAME),
                    DBUS_PATH,
                    Some(DBUS_IFACE),
                    "NameHasOwner",
                    &(name.as_str(),),
                )
                .await
                .map_err(map_bus_error)?;
            verify_sender(&message, DBUS_NAME)?;
            decode_body(&message)
        })
    }

    pub fn current_owner(&self) -> Result<Option<String>, LogindError> {
        let connection = self.connection()?;
        let outcome: Result<String, LogindError> = self.block_on(async {
            let call = connection
                .call_method(
                    Some(DBUS_NAME),
                    DBUS_PATH,
                    Some(DBUS_IFACE),
                    "GetNameOwner",
                    &(LOGIND_BUS_NAME,),
                )
                .await;
            if let Err(err) = &call {
                let text = err.to_string();
                if text.contains("NameHasNoOwner") {
                    return Err(LogindError::NoOwner);
                }
            }
            let message = call.map_err(map_bus_error)?;
            verify_sender(&message, DBUS_NAME)?;
            decode_body(&message)
        });
        match outcome {
            Ok(name) => Ok((!name.is_empty()).then_some(name)),
            Err(LogindError::NoOwner) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn block_on<F, T>(&self, future: F) -> Result<T, LogindError>
    where
        F: std::future::Future<Output = Result<T, LogindError>>,
    {
        self.inner.runtime.block_on(async {
            match tokio::time::timeout(self.inner.call_timeout, future).await {
                Ok(result) => result,
                Err(_) => Err(LogindError::Timeout),
            }
        })
    }

    async fn call_on_owner(
        &self,
        owner: &str,
        path: &str,
        interface: &str,
        method: &str,
        body: &(impl Serialize + DynamicType),
    ) -> Result<zbus::Message, LogindError> {
        let connection = self.connection()?;
        let message = connection
            .call_method(Some(owner), path, Some(interface), method, body)
            .await
            .map_err(map_bus_error)?;
        verify_sender(&message, owner)?;
        Ok(message)
    }

    fn block_on_until<F, T>(&self, deadline: Instant, future: F) -> Result<T, LogindError>
    where
        F: std::future::Future<Output = Result<T, LogindError>>,
    {
        let remaining = deadline.saturating_duration_since(Instant::now());
        // A platform acknowledgement is a duty even when the budget is
        // exhausted: still issue exactly one call with a minimal bounded wait
        // rather than silently dropping it.
        let budget = if remaining.is_zero() {
            Duration::from_millis(1)
        } else {
            remaining.min(self.inner.call_timeout)
        };
        self.inner.runtime.block_on(async {
            match tokio::time::timeout(budget, future).await {
                Ok(result) => result,
                Err(_) => Err(LogindError::Timeout),
            }
        })
    }

    pub fn get_session_by_pid(&self, owner: &str, pid: u32) -> Result<String, LogindError> {
        let owner = owner.to_string();
        self.block_on(async move {
            let message = self
                .call_on_owner(
                    &owner,
                    LOGIND_MANAGER_PATH,
                    LOGIND_MANAGER_IFACE,
                    "GetSessionByPID",
                    &(pid,),
                )
                .await?;
            let path: OwnedObjectPath = decode_body(&message)?;
            Ok(path.to_string())
        })
    }

    pub fn get_session(&self, owner: &str, session_id: &str) -> Result<String, LogindError> {
        let owner = owner.to_string();
        let session_id = session_id.to_string();
        self.block_on(async move {
            let message = self
                .call_on_owner(
                    &owner,
                    LOGIND_MANAGER_PATH,
                    LOGIND_MANAGER_IFACE,
                    "GetSession",
                    &(session_id.as_str(),),
                )
                .await?;
            let path: OwnedObjectPath = decode_body(&message)?;
            Ok(path.to_string())
        })
    }

    pub fn get_seat(&self, owner: &str, seat_name: &str) -> Result<String, LogindError> {
        let owner = owner.to_string();
        let seat_name = seat_name.to_string();
        self.block_on(async move {
            let message = self
                .call_on_owner(
                    &owner,
                    LOGIND_MANAGER_PATH,
                    LOGIND_MANAGER_IFACE,
                    "GetSeat",
                    &(seat_name.as_str(),),
                )
                .await?;
            let path: OwnedObjectPath = decode_body(&message)?;
            Ok(path.to_string())
        })
    }

    pub fn list_seats(&self, owner: &str) -> Result<Vec<(String, String)>, LogindError> {
        let owner = owner.to_string();
        self.block_on(async move {
            let message = self
                .call_on_owner(
                    &owner,
                    LOGIND_MANAGER_PATH,
                    LOGIND_MANAGER_IFACE,
                    "ListSeats",
                    &(),
                )
                .await?;
            let seats: Vec<(String, OwnedObjectPath)> = decode_body(&message)?;
            Ok(seats
                .into_iter()
                .map(|(name, path)| (name, path.to_string()))
                .collect())
        })
    }

    /// Current logind session directory, used as independent residual proof
    /// during reconciliation instead of assuming a missing Session.
    pub fn list_sessions(&self, owner: &str) -> Result<Vec<LogindSessionSummary>, LogindError> {
        let owner = owner.to_string();
        self.block_on(async move {
            let message = self
                .call_on_owner(
                    &owner,
                    LOGIND_MANAGER_PATH,
                    LOGIND_MANAGER_IFACE,
                    "ListSessions",
                    &(),
                )
                .await?;
            let sessions: Vec<(String, u32, String, String, OwnedObjectPath)> =
                decode_body(&message)?;
            Ok(sessions
                .into_iter()
                .map(|(id, uid, user_name, seat, path)| LogindSessionSummary {
                    id,
                    uid,
                    user_name,
                    seat,
                    path: path.to_string(),
                })
                .collect())
        })
    }

    pub fn session_props(
        &self,
        owner: &str,
        session_path: &str,
    ) -> Result<LogindSession, LogindError> {
        let owner = owner.to_string();
        let session_path = session_path.to_string();
        self.block_on(async move {
            let message = self
                .call_on_owner(
                    &owner,
                    &session_path,
                    PROPERTIES_IFACE,
                    "GetAll",
                    &(LOGIND_SESSION_IFACE,),
                )
                .await?;
            let properties: HashMap<String, OwnedValue> = decode_body(&message)?;
            parse_session_properties(&session_path, properties)
        })
    }

    pub fn seat_active_session(
        &self,
        owner: &str,
        seat_path: &str,
    ) -> Result<ActiveSession, LogindError> {
        let owner = owner.to_string();
        let seat_path = seat_path.to_string();
        self.block_on(async move {
            let message = self
                .call_on_owner(
                    &owner,
                    &seat_path,
                    PROPERTIES_IFACE,
                    "Get",
                    &(LOGIND_SEAT_IFACE, "ActiveSession"),
                )
                .await?;
            let value: OwnedValue = decode_body(&message)?;
            let (id, path): (String, OwnedObjectPath) = value
                .try_into()
                .map_err(|err| LogindError::Protocol(format!("seat ActiveSession: {err}")))?;
            Ok(ActiveSession {
                id,
                path: path.to_string(),
            })
        })
    }

    pub fn take_control(
        &self,
        owner: &str,
        session_path: &str,
        force: bool,
    ) -> Result<(), LogindError> {
        let owner = owner.to_string();
        let session_path = session_path.to_string();
        self.block_on(async move {
            let _message = self
                .call_on_owner(
                    &owner,
                    &session_path,
                    LOGIND_SESSION_IFACE,
                    "TakeControl",
                    &(force,),
                )
                .await?;
            Ok(())
        })
    }

    pub fn release_control(&self, owner: &str, session_path: &str) -> Result<(), LogindError> {
        let owner = owner.to_string();
        let session_path = session_path.to_string();
        self.block_on(async move {
            let _message = self
                .call_on_owner(
                    &owner,
                    &session_path,
                    LOGIND_SESSION_IFACE,
                    "ReleaseControl",
                    &(),
                )
                .await?;
            Ok(())
        })
    }

    pub fn take_device(
        &self,
        owner: &str,
        session_path: &str,
        major: u32,
        minor: u32,
    ) -> Result<TakeDevice, LogindError> {
        let owner = owner.to_string();
        let session_path = session_path.to_string();
        self.block_on(async move {
            let message = self
                .call_on_owner(
                    &owner,
                    &session_path,
                    LOGIND_SESSION_IFACE,
                    "TakeDevice",
                    &(major, minor),
                )
                .await?;
            let body = message.body();
            let (fd, paused): (zbus::zvariant::Fd<'_>, bool) = body
                .deserialize()
                .map_err(|err| LogindError::Protocol(err.to_string()))?;
            let fd = OwnedFd::try_from(fd)
                .map_err(|err| LogindError::Protocol(format!("TakeDevice fd: {err}")))?;
            Ok(TakeDevice { fd, paused })
        })
    }

    pub fn release_device(
        &self,
        owner: &str,
        session_path: &str,
        major: u32,
        minor: u32,
    ) -> Result<(), LogindError> {
        let owner = owner.to_string();
        let session_path = session_path.to_string();
        self.block_on(async move {
            let _message = self
                .call_on_owner(
                    &owner,
                    &session_path,
                    LOGIND_SESSION_IFACE,
                    "ReleaseDevice",
                    &(major, minor),
                )
                .await?;
            Ok(())
        })
    }

    pub fn pause_device_complete(
        &self,
        owner: &str,
        session_path: &str,
        major: u32,
        minor: u32,
        deadline: Instant,
    ) -> Result<(), LogindError> {
        let owner = owner.to_string();
        let session_path = session_path.to_string();
        self.block_on_until(deadline, async move {
            let _message = self
                .call_on_owner(
                    &owner,
                    &session_path,
                    LOGIND_SESSION_IFACE,
                    "PauseDeviceComplete",
                    &(major, minor),
                )
                .await?;
            Ok(())
        })
    }

    pub fn terminate_session(&self, owner: &str, session_id: &str) -> Result<(), LogindError> {
        let owner = owner.to_string();
        let session_id = session_id.to_string();
        self.block_on(async move {
            let _message = self
                .call_on_owner(
                    &owner,
                    LOGIND_MANAGER_PATH,
                    LOGIND_MANAGER_IFACE,
                    "TerminateSession",
                    &(session_id.as_str(),),
                )
                .await?;
            Ok(())
        })
    }

    /// Listen for logind owner changes, session pause/resume signals and
    /// activity property changes. Consumers must still verify each signal's
    /// sender against the current unique owner and object path.
    pub fn start_events(&self) -> Result<Receiver<LogindEvent>, LogindError> {
        let (sender, receiver) = mpsc::channel();
        let (ready_sender, ready_receiver) = mpsc::channel();
        let connection = self.connection()?;
        let owner_rule = MatchRule::builder()
            .msg_type(MessageType::Signal)
            .sender(DBUS_NAME)
            .map_err(|err| LogindError::Bus(err.to_string()))?
            .interface(DBUS_IFACE)
            .map_err(|err| LogindError::Bus(err.to_string()))?
            .member("NameOwnerChanged")
            .map_err(|err| LogindError::Bus(err.to_string()))?
            .add_arg(LOGIND_BUS_NAME)
            .map_err(|err| LogindError::Bus(err.to_string()))?
            .build();
        let session_rule = MatchRule::builder()
            .msg_type(MessageType::Signal)
            .interface(LOGIND_SESSION_IFACE)
            .map_err(|err| LogindError::Bus(err.to_string()))?
            .build();
        let property_rule = MatchRule::builder()
            .msg_type(MessageType::Signal)
            .interface(PROPERTIES_IFACE)
            .map_err(|err| LogindError::Bus(err.to_string()))?
            .build();
        let seat_rule = MatchRule::builder()
            .msg_type(MessageType::Signal)
            .interface(LOGIND_MANAGER_IFACE)
            .map_err(|err| LogindError::Bus(err.to_string()))?
            .path(LOGIND_MANAGER_PATH)
            .map_err(|err| LogindError::Bus(err.to_string()))?
            .build();
        self.inner.runtime.spawn(forward_events(
            connection,
            owner_rule,
            session_rule,
            property_rule,
            seat_rule,
            sender,
            ready_sender,
        ));
        match ready_receiver.recv_timeout(self.inner.call_timeout) {
            Ok(Ok(())) => Ok(receiver),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(LogindError::Timeout),
        }
    }
}

async fn forward_events(
    connection: Connection,
    owner_rule: MatchRule<'static>,
    session_rule: MatchRule<'static>,
    property_rule: MatchRule<'static>,
    seat_rule: MatchRule<'static>,
    sender: Sender<LogindEvent>,
    ready: Sender<Result<(), LogindError>>,
) {
    let owner_stream = match MessageStream::for_match_rule(owner_rule, &connection, Some(32)).await
    {
        Ok(stream) => stream,
        Err(err) => {
            let _ = ready.send(Err(LogindError::Bus(err.to_string())));
            return;
        }
    };
    let session_stream =
        match MessageStream::for_match_rule(session_rule, &connection, Some(64)).await {
            Ok(stream) => stream,
            Err(err) => {
                let _ = ready.send(Err(LogindError::Bus(err.to_string())));
                return;
            }
        };
    let property_stream =
        match MessageStream::for_match_rule(property_rule, &connection, Some(128)).await {
            Ok(stream) => stream,
            Err(err) => {
                let _ = ready.send(Err(LogindError::Bus(err.to_string())));
                return;
            }
        };
    let seat_stream = match MessageStream::for_match_rule(seat_rule, &connection, Some(16)).await {
        Ok(stream) => stream,
        Err(err) => {
            let _ = ready.send(Err(LogindError::Bus(err.to_string())));
            return;
        }
    };
    let _ = ready.send(Ok(()));
    let mut owner_stream = owner_stream;
    let mut session_stream = session_stream;
    let mut property_stream = property_stream;
    let mut seat_stream = seat_stream;
    loop {
        tokio::select! {
            message = owner_stream.next() => {
                let Some(Ok(message)) = message else {
                    let _ = sender.send(LogindEvent::StreamEnded);
                    return;
                };
                if let Ok((name, old_owner, new_owner)) = message.body().deserialize::<(String, String, String)>() {
                    if name == LOGIND_BUS_NAME {
                        let _ = sender.send(LogindEvent::OwnerChanged {
                            new_owner: (!new_owner.is_empty()).then_some(new_owner),
                            old_owner: (!old_owner.is_empty()).then_some(old_owner),
                        });
                    }
                }
            }
            message = session_stream.next() => {
                let Some(Ok(message)) = message else {
                    let _ = sender.send(LogindEvent::StreamEnded);
                    return;
                };
                let Some(event) = decode_session_signal(&message) else { continue };
                let _ = sender.send(event);
            }
            message = property_stream.next() => {
                let Some(Ok(message)) = message else {
                    let _ = sender.send(LogindEvent::StreamEnded);
                    return;
                };
                let Some(event) = decode_property_signal(&message) else { continue };
                let _ = sender.send(event);
            }
            message = seat_stream.next() => {
                let Some(Ok(message)) = message else {
                    let _ = sender.send(LogindEvent::StreamEnded);
                    return;
                };
                let Some(event) = decode_seat_signal(&message) else { continue };
                let _ = sender.send(event);
            }
        }
    }
}

fn decode_seat_signal(message: &zbus::Message) -> Option<LogindEvent> {
    let header = message.header();
    let member = header.member()?.as_str();
    let manager_path = header.path()?.to_string();
    let sender = header.sender().map(|name| name.to_string());
    let body = message.body();
    match member {
        "SeatNew" | "SeatRemoved" => {
            // The signal header carries the Manager path; the actual Seat
            // object comes from the payload and is verified by the consumer
            // against the authority's seat directory.
            let (seat_name, seat_path): (String, OwnedObjectPath) = body.deserialize().ok()?;
            let seat_path = seat_path.to_string();
            if member == "SeatNew" {
                Some(LogindEvent::SeatNew {
                    sender,
                    manager_path,
                    seat_path,
                    seat_name,
                })
            } else {
                Some(LogindEvent::SeatRemoved {
                    sender,
                    manager_path,
                    seat_path,
                    seat_name,
                })
            }
        }
        _ => None,
    }
}

fn decode_session_signal(message: &zbus::Message) -> Option<LogindEvent> {
    let header = message.header();
    let member = header.member()?.as_str();
    let path = header.path()?.to_string();
    let sender = header.sender().map(|name| name.to_string());
    let session_id = path.rsplit('/').next().unwrap_or("").to_string();
    let body = message.body();
    match member {
        "PauseDevice" => {
            let (major, minor, kind): (u32, u32, String) = body.deserialize().ok()?;
            let kind = match kind.as_str() {
                "pause" => PauseKind::Pause,
                "force" => PauseKind::Force,
                "gone" => PauseKind::Gone,
                _ => return None,
            };
            Some(LogindEvent::PauseDevice {
                sender,
                session_id,
                session_path: path,
                major,
                minor,
                kind,
                received_at: Instant::now(),
            })
        }
        "ResumeDevice" => {
            let (major, minor, fd): (u32, u32, zbus::zvariant::Fd<'_>) = body.deserialize().ok()?;
            let fd = OwnedFd::try_from(fd).ok();
            Some(LogindEvent::ResumeDevice {
                sender,
                session_id,
                session_path: path,
                major,
                minor,
                fd,
                paused: false,
            })
        }
        _ => None,
    }
}

fn decode_property_signal(message: &zbus::Message) -> Option<LogindEvent> {
    let header = message.header();
    if header.member()?.as_str() != "PropertiesChanged" {
        return None;
    }
    let path = header.path()?.to_string();
    let sender = header.sender().map(|name| name.to_string());
    let body = message.body();
    let (interface, changed, _invalidated): (String, HashMap<String, OwnedValue>, Vec<String>) =
        body.deserialize().ok()?;
    match interface.as_str() {
        LOGIND_SESSION_IFACE => {
            let active = changed
                .get("Active")
                .and_then(|value| bool::try_from(value).ok());
            let seat = changed.get("Seat").and_then(|value| {
                let (name, seat_path): (String, OwnedObjectPath) =
                    value.try_clone().ok()?.try_into().ok()?;
                Some((name, seat_path.to_string()))
            });
            Some(LogindEvent::SessionChanged {
                sender,
                session_path: path,
                active,
                seat,
            })
        }
        LOGIND_SEAT_IFACE => {
            let active_session = changed.get("ActiveSession").and_then(|value| {
                let (id, session_path): (String, OwnedObjectPath) =
                    value.try_clone().ok()?.try_into().ok()?;
                Some(ActiveSession {
                    id,
                    path: session_path.to_string(),
                })
            });
            Some(LogindEvent::SeatChanged {
                sender,
                seat_path: path,
                active_session,
            })
        }
        _ => None,
    }
}

fn verify_sender(message: &zbus::Message, expected: &str) -> Result<(), LogindError> {
    let actual = message.header().sender().map(|name| name.to_string());
    if actual.as_deref() != Some(expected) {
        return Err(LogindError::OwnerMismatch {
            expected: expected.to_string(),
            actual,
        });
    }
    Ok(())
}

fn decode_body<T>(message: &zbus::Message) -> Result<T, LogindError>
where
    T: DeserializeOwned + zbus::zvariant::Type,
{
    message
        .body()
        .deserialize::<T>()
        .map_err(|err| LogindError::Protocol(err.to_string()))
}

fn map_bus_error(err: zbus::Error) -> LogindError {
    match err {
        zbus::Error::FDO(fdo) => map_fdo_error(*fdo),
        zbus::Error::MethodError(name, detail, _) => {
            let name = name.to_string();
            let detail = detail.map(|value| value.to_string()).unwrap_or_default();
            LogindError::Remote(if detail.is_empty() {
                name
            } else {
                format!("{name}: {detail}")
            })
        }
        other => LogindError::Bus(other.to_string()),
    }
}

fn map_fdo_error(err: zbus::fdo::Error) -> LogindError {
    match err {
        zbus::fdo::Error::NameHasNoOwner(_) => LogindError::NoOwner,
        other => LogindError::Remote(other.to_string()),
    }
}

fn parse_session_properties(
    path: &str,
    properties: HashMap<String, OwnedValue>,
) -> Result<LogindSession, LogindError> {
    let get = |key: &str| -> Result<&OwnedValue, LogindError> {
        properties
            .get(key)
            .ok_or_else(|| LogindError::Protocol(format!("session {path} missing {key}")))
    };
    let id: String = get("Id")?
        .try_clone()
        .map_err(|err| LogindError::Protocol(err.to_string()))?
        .try_into()
        .map_err(|err| LogindError::Protocol(format!("session Id: {err}")))?;
    let (uid, _user_path): (u32, OwnedObjectPath) = get("User")?
        .try_clone()
        .map_err(|err| LogindError::Protocol(err.to_string()))?
        .try_into()
        .map_err(|err| LogindError::Protocol(format!("session User: {err}")))?;
    let (seat, seat_path): (String, OwnedObjectPath) = get("Seat")?
        .try_clone()
        .map_err(|err| LogindError::Protocol(err.to_string()))?
        .try_into()
        .map_err(|err| LogindError::Protocol(format!("session Seat: {err}")))?;
    let class: String = get("Class")?
        .try_clone()
        .map_err(|err| LogindError::Protocol(err.to_string()))?
        .try_into()
        .map_err(|err| LogindError::Protocol(format!("session Class: {err}")))?;
    let leader: u32 = get("Leader")?
        .try_clone()
        .map_err(|err| LogindError::Protocol(err.to_string()))?
        .try_into()
        .map_err(|err| LogindError::Protocol(format!("session Leader: {err}")))?;
    let active: bool = get("Active")?
        .try_clone()
        .map_err(|err| LogindError::Protocol(err.to_string()))?
        .try_into()
        .map_err(|err| LogindError::Protocol(format!("session Active: {err}")))?;
    let vtnr = properties
        .get("VTNr")
        .and_then(|value| u32::try_from(value.try_clone().ok()?).ok())
        .unwrap_or(0);
    let state = properties
        .get("State")
        .and_then(|value| String::try_from(value.try_clone().ok()?).ok())
        .unwrap_or_default();
    let session_type = properties
        .get("Type")
        .and_then(|value| String::try_from(value.try_clone().ok()?).ok())
        .unwrap_or_default();
    let controller = properties.get("Controller").and_then(|value| {
        let (name, path): (String, OwnedObjectPath) = value.try_clone().ok()?.try_into().ok()?;
        if name.is_empty() || path.as_str() == "/" {
            None
        } else {
            Some(name)
        }
    });
    let scope: String = get("Scope")?
        .try_clone()
        .map_err(|err| LogindError::Protocol(err.to_string()))?
        .try_into()
        .map_err(|err| LogindError::Protocol(format!("session Scope: {err}")))?;
    let timestamp_monotonic: u64 = get("TimestampMonotonic")?
        .try_clone()
        .map_err(|err| LogindError::Protocol(err.to_string()))?
        .try_into()
        .map_err(|err| LogindError::Protocol(format!("session TimestampMonotonic: {err}")))?;
    Ok(LogindSession {
        id,
        path: path.to_string(),
        uid,
        seat,
        seat_path: seat_path.to_string(),
        class,
        leader,
        active,
        vtnr,
        state,
        session_type,
        controller,
        scope,
        timestamp_monotonic,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::zvariant::{OwnedObjectPath, OwnedValue, Structure, Value};

    fn signal(
        path: &'static str,
        interface: &'static str,
        member: &'static str,
    ) -> zbus::message::Builder<'static> {
        zbus::Message::signal(path, interface, member)
            .expect("signal builder")
            .sender(":1.42")
            .expect("sender")
    }

    fn object_path(path: &str) -> OwnedObjectPath {
        OwnedObjectPath::try_from(path.to_string()).expect("object path")
    }

    fn structured_value(value: Structure<'_>) -> OwnedValue {
        OwnedValue::try_from(value).expect("owned structure")
    }

    #[test]
    fn pause_kind_strings_map_to_platform_obligations() {
        let parse = |kind: &str| match kind {
            "pause" => Some(PauseKind::Pause),
            "force" => Some(PauseKind::Force),
            "gone" => Some(PauseKind::Gone),
            _ => None,
        };
        assert_eq!(parse("pause"), Some(PauseKind::Pause));
        assert_eq!(parse("force"), Some(PauseKind::Force));
        assert_eq!(parse("gone"), Some(PauseKind::Gone));
        assert_eq!(parse("other"), None);
    }

    #[test]
    fn session_signals_decode_pause_and_resume_with_sender_and_path() {
        let pause = signal(
            "/org/freedesktop/login1/session/c1",
            LOGIND_SESSION_IFACE,
            "PauseDevice",
        )
        .build(&(7u32, 2u32, "pause"))
        .expect("pause message");
        match decode_session_signal(&pause).expect("pause event") {
            LogindEvent::PauseDevice {
                sender,
                session_id,
                session_path,
                major,
                minor,
                kind,
                ..
            } => {
                assert_eq!(sender.as_deref(), Some(":1.42"));
                assert_eq!(session_id, "c1");
                assert_eq!(session_path, "/org/freedesktop/login1/session/c1");
                assert_eq!((major, minor), (7, 2));
                assert_eq!(kind, PauseKind::Pause);
            }
            other => panic!("unexpected event {other:?}"),
        }
        for (name, expected) in [("force", PauseKind::Force), ("gone", PauseKind::Gone)] {
            let message = signal(
                "/org/freedesktop/login1/session/c1",
                LOGIND_SESSION_IFACE,
                "PauseDevice",
            )
            .build(&(1u32, 0u32, name))
            .expect("pause message");
            assert!(
                matches!(
                    decode_session_signal(&message),
                    Some(LogindEvent::PauseDevice { kind, .. }) if kind == expected
                ),
                "{name} must decode to {expected:?}"
            );
        }
        let unknown = signal(
            "/org/freedesktop/login1/session/c1",
            LOGIND_SESSION_IFACE,
            "PauseDevice",
        )
        .build(&(1u32, 0u32, "other"))
        .expect("pause message");
        assert!(decode_session_signal(&unknown).is_none());

        let dev_null = std::fs::File::open("/dev/null").expect("dev null");
        let fd = zbus::zvariant::Fd::from(std::os::fd::OwnedFd::from(dev_null));
        let resume = signal(
            "/org/freedesktop/login1/session/c1",
            LOGIND_SESSION_IFACE,
            "ResumeDevice",
        )
        .build(&(4u32, 5u32, fd))
        .expect("resume message");
        match decode_session_signal(&resume).expect("resume event") {
            LogindEvent::ResumeDevice {
                session_id,
                major,
                minor,
                fd,
                paused,
                ..
            } => {
                assert_eq!(session_id, "c1");
                assert_eq!((major, minor), (4, 5));
                assert!(fd.is_some(), "the resumed device fd must be retained");
                assert!(!paused);
            }
            other => panic!("unexpected event {other:?}"),
        }
    }

    #[test]
    fn seat_signals_decode_new_and_removed_objects_from_the_payload() {
        let seat_path = object_path("/org/freedesktop/login1/seat/seat0");
        let seat_new = signal(LOGIND_MANAGER_PATH, LOGIND_MANAGER_IFACE, "SeatNew")
            .build(&("seat0".to_string(), seat_path.clone()))
            .expect("seat new message");
        match decode_seat_signal(&seat_new).expect("seat new event") {
            LogindEvent::SeatNew {
                sender,
                manager_path,
                seat_path,
                seat_name,
            } => {
                assert_eq!(sender.as_deref(), Some(":1.42"));
                assert_eq!(manager_path, LOGIND_MANAGER_PATH);
                assert_eq!(seat_path, "/org/freedesktop/login1/seat/seat0");
                assert_eq!(seat_name, "seat0");
            }
            other => panic!("unexpected event {other:?}"),
        }
        let seat_removed = signal(LOGIND_MANAGER_PATH, LOGIND_MANAGER_IFACE, "SeatRemoved")
            .build(&("seat0".to_string(), seat_path))
            .expect("seat removed message");
        assert!(matches!(
            decode_seat_signal(&seat_removed),
            Some(LogindEvent::SeatRemoved { seat_name, .. }) if seat_name == "seat0"
        ));
        let unrelated = signal(LOGIND_MANAGER_PATH, LOGIND_MANAGER_IFACE, "SessionNew")
            .build(&())
            .expect("unrelated message");
        assert!(decode_seat_signal(&unrelated).is_none());
    }

    #[test]
    fn property_signals_decode_session_and_seat_changes() {
        let session_path = "/org/freedesktop/login1/session/c1";
        let seat_path = object_path("/org/freedesktop/login1/seat/seat0");
        let mut changed = HashMap::new();
        changed.insert("Active".to_string(), OwnedValue::from(true));
        changed.insert(
            "Seat".to_string(),
            structured_value(Structure::from(("seat0".to_string(), seat_path.clone()))),
        );
        let session_message = signal(session_path, PROPERTIES_IFACE, "PropertiesChanged")
            .build(&(
                LOGIND_SESSION_IFACE.to_string(),
                changed,
                Vec::<String>::new(),
            ))
            .expect("session properties message");
        match decode_property_signal(&session_message).expect("session change") {
            LogindEvent::SessionChanged {
                session_path: path,
                active,
                seat,
                ..
            } => {
                assert_eq!(path, session_path);
                assert_eq!(active, Some(true));
                assert_eq!(seat, Some(("seat0".to_string(), seat_path.to_string())));
            }
            other => panic!("unexpected event {other:?}"),
        }

        let mut changed = HashMap::new();
        changed.insert(
            "ActiveSession".to_string(),
            structured_value(Structure::from((
                "c1".to_string(),
                object_path(session_path),
            ))),
        );
        let seat_message = signal(
            "/org/freedesktop/login1/seat/seat0",
            PROPERTIES_IFACE,
            "PropertiesChanged",
        )
        .build(&(LOGIND_SEAT_IFACE.to_string(), changed, Vec::<String>::new()))
        .expect("seat properties message");
        match decode_property_signal(&seat_message).expect("seat change") {
            LogindEvent::SeatChanged {
                seat_path: path,
                active_session,
                ..
            } => {
                assert_eq!(path, "/org/freedesktop/login1/seat/seat0");
                assert_eq!(
                    active_session.map(|session| (session.id, session.path)),
                    Some(("c1".to_string(), session_path.to_string()))
                );
            }
            other => panic!("unexpected event {other:?}"),
        }

        let unknown_interface = signal(session_path, PROPERTIES_IFACE, "PropertiesChanged")
            .build(&(
                "org.freedesktop.other".to_string(),
                HashMap::<String, OwnedValue>::new(),
                Vec::<String>::new(),
            ))
            .expect("unknown properties message");
        assert!(decode_property_signal(&unknown_interface).is_none());
    }

    #[test]
    fn session_properties_parse_required_and_optional_fields() {
        let session_path = "/org/freedesktop/login1/session/c1";
        let mut properties: HashMap<String, OwnedValue> = HashMap::new();
        properties.insert(
            "Id".to_string(),
            OwnedValue::try_from(Value::from("c1")).unwrap(),
        );
        properties.insert(
            "User".to_string(),
            structured_value(Structure::from((
                1000u32,
                object_path("/org/freedesktop/login1/user/_1000"),
            ))),
        );
        properties.insert(
            "Seat".to_string(),
            structured_value(Structure::from((
                "seat0".to_string(),
                object_path("/org/freedesktop/login1/seat/seat0"),
            ))),
        );
        properties.insert(
            "Class".to_string(),
            OwnedValue::try_from(Value::from("user")).unwrap(),
        );
        properties.insert("Leader".to_string(), OwnedValue::from(4242u32));
        properties.insert("Active".to_string(), OwnedValue::from(true));
        properties.insert("VTNr".to_string(), OwnedValue::from(1u32));
        properties.insert(
            "State".to_string(),
            OwnedValue::try_from(Value::from("active")).unwrap(),
        );
        properties.insert(
            "Type".to_string(),
            OwnedValue::try_from(Value::from("wayland")).unwrap(),
        );
        properties.insert(
            "Controller".to_string(),
            structured_value(Structure::from((
                "seat0".to_string(),
                object_path("/org/freedesktop/login1/seat/seat0"),
            ))),
        );
        properties.insert(
            "Scope".to_string(),
            OwnedValue::try_from(Value::from("session")).unwrap(),
        );
        properties.insert("TimestampMonotonic".to_string(), OwnedValue::from(99u64));

        let required = properties.clone();
        let session = parse_session_properties(session_path, properties).expect("session");
        assert_eq!(session.id, "c1");
        assert_eq!(session.path, session_path);
        assert_eq!(session.uid, 1000);
        assert_eq!(session.seat, "seat0");
        assert_eq!(session.seat_path, "/org/freedesktop/login1/seat/seat0");
        assert_eq!(session.class, "user");
        assert_eq!(session.leader, 4242);
        assert!(session.active);
        assert_eq!(session.vtnr, 1);
        assert_eq!(session.state, "active");
        assert_eq!(session.session_type, "wayland");
        assert_eq!(session.controller.as_deref(), Some("seat0"));
        assert_eq!(session.scope, "session");
        assert_eq!(session.timestamp_monotonic, 99);

        let mut missing_id = HashMap::new();
        missing_id.insert("Active".to_string(), OwnedValue::from(true));
        assert!(matches!(
            parse_session_properties(session_path, missing_id),
            Err(LogindError::Protocol(_))
        ));

        let mut missing_scope = required.clone();
        missing_scope.remove("Scope");
        assert!(matches!(
            parse_session_properties(session_path, missing_scope),
            Err(LogindError::Protocol(_))
        ));
        let mut missing_timestamp = required.clone();
        missing_timestamp.remove("TimestampMonotonic");
        assert!(matches!(
            parse_session_properties(session_path, missing_timestamp),
            Err(LogindError::Protocol(_))
        ));
        let mut wrong_scope = required.clone();
        wrong_scope.insert("Scope".to_string(), OwnedValue::from(1u32));
        assert!(matches!(
            parse_session_properties(session_path, wrong_scope),
            Err(LogindError::Protocol(_))
        ));
        let mut wrong_timestamp = required;
        wrong_timestamp.insert(
            "TimestampMonotonic".to_string(),
            OwnedValue::try_from(Value::from("99")).unwrap(),
        );
        assert!(matches!(
            parse_session_properties(session_path, wrong_timestamp),
            Err(LogindError::Protocol(_))
        ));

        let mut empty_controller: HashMap<String, OwnedValue> = HashMap::new();
        empty_controller.insert(
            "Id".to_string(),
            OwnedValue::try_from(Value::from("c1")).unwrap(),
        );
        empty_controller.insert(
            "User".to_string(),
            structured_value(Structure::from((
                1000u32,
                object_path("/org/freedesktop/login1/user/_1000"),
            ))),
        );
        empty_controller.insert(
            "Seat".to_string(),
            structured_value(Structure::from((
                "seat0".to_string(),
                object_path("/org/freedesktop/login1/seat/seat0"),
            ))),
        );
        empty_controller.insert(
            "Class".to_string(),
            OwnedValue::try_from(Value::from("user")).unwrap(),
        );
        empty_controller.insert("Leader".to_string(), OwnedValue::from(1u32));
        empty_controller.insert("Active".to_string(), OwnedValue::from(false));
        empty_controller.insert(
            "Scope".to_string(),
            OwnedValue::try_from(Value::from("session")).unwrap(),
        );
        empty_controller.insert("TimestampMonotonic".to_string(), OwnedValue::from(42u64));
        empty_controller.insert(
            "Controller".to_string(),
            structured_value(Structure::from((String::new(), object_path("/")))),
        );
        let session = parse_session_properties(session_path, empty_controller).expect("session");
        assert_eq!(session.controller, None);
        assert_eq!(session.vtnr, 0);
        assert_eq!(session.scope, "session");
        assert_eq!(session.timestamp_monotonic, 42);
    }

    #[test]
    fn sender_checks_reject_foreign_senders_and_bus_errors_map_explicitly() {
        let message = signal(
            "/org/freedesktop/login1/session/c1",
            LOGIND_SESSION_IFACE,
            "PauseDevice",
        )
        .build(&(1u32, 0u32, "pause"))
        .expect("message");
        assert!(verify_sender(&message, ":1.42").is_ok());
        match verify_sender(&message, ":1.99") {
            Err(LogindError::OwnerMismatch { expected, actual }) => {
                assert_eq!(expected, ":1.99");
                assert_eq!(actual.as_deref(), Some(":1.42"));
            }
            other => panic!("unexpected result {other:?}"),
        }
        let decoded = decode_body::<(u32, u32, String)>(&message).expect("body");
        assert_eq!(decoded, (1, 0, "pause".to_string()));
        assert!(matches!(
            decode_body::<(bool,)>(&message),
            Err(LogindError::Protocol(_))
        ));
        assert!(matches!(
            map_fdo_error(zbus::fdo::Error::NameHasNoOwner(
                "org.freedesktop.login1".to_string()
            )),
            LogindError::NoOwner
        ));
        assert!(matches!(
            map_fdo_error(zbus::fdo::Error::Failed("boom".to_string())),
            LogindError::Remote(_)
        ));
        assert!(matches!(
            map_bus_error(zbus::Error::Failure("boom".to_string())),
            LogindError::Bus(_)
        ));
        assert!(matches!(
            map_bus_error(zbus::Error::FDO(Box::new(
                zbus::fdo::Error::NameHasNoOwner("org.freedesktop.login1".to_string())
            ))),
            LogindError::NoOwner
        ));
    }
}
