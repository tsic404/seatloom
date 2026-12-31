//! System-manager queries used to prove peer unit generations.

use std::collections::HashMap;
use std::time::Duration;

use serde::Serialize;
use zbus::zvariant::{DynamicType, OwnedValue};
use zbus::Connection;

use crate::trust::{ServiceManager, UnitState};
use crate::wire::monotonic_now_ns;

const DBUS_NAME: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const DBUS_IFACE: &str = "org.freedesktop.DBus";
const SYSTEMD_BUS_NAME: &str = "org.freedesktop.systemd1";
const SYSTEMD_MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";
const SYSTEMD_UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";
const SYSTEMD_SERVICE_IFACE: &str = "org.freedesktop.systemd1.Service";
const SYSTEMD_SOCKET_IFACE: &str = "org.freedesktop.systemd1.Socket";
const PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";

pub struct DbusServiceManager {
    connection: Connection,
    runtime: tokio::runtime::Runtime,
    call_timeout: Duration,
}

impl DbusServiceManager {
    pub fn connect_system(call_timeout: Duration) -> Result<Self, String> {
        Self::connect(None, call_timeout)
    }

    pub fn connect_address(address: &str, call_timeout: Duration) -> Result<Self, String> {
        Self::connect(Some(address.to_string()), call_timeout)
    }

    fn connect(address: Option<String>, call_timeout: Duration) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|err| format!("systemd runtime: {err}"))?;
        let connection = runtime.block_on(async {
            let builder = match &address {
                Some(address) => zbus::connection::Builder::address(address.as_str())
                    .map_err(|err| format!("systemd bus address: {err}"))?,
                None => zbus::connection::Builder::system()
                    .map_err(|err| format!("systemd system bus: {err}"))?,
            };
            builder
                .build()
                .await
                .map_err(|err| format!("systemd bus connect: {err}"))
        })?;
        Ok(Self {
            connection,
            runtime,
            call_timeout,
        })
    }

    fn call_timeout_until(&self, deadline_monotonic_ns: u64) -> Result<Duration, String> {
        bounded_call_timeout(self.call_timeout, deadline_monotonic_ns)
    }

    fn resolve_manager_owner(&self, deadline_monotonic_ns: u64) -> Result<String, String> {
        let timeout = self.call_timeout_until(deadline_monotonic_ns)?;
        let message = self
            .runtime
            .block_on(async {
                tokio::time::timeout(
                    timeout,
                    self.connection.call_method(
                        Some(DBUS_NAME),
                        DBUS_PATH,
                        Some(DBUS_IFACE),
                        "GetNameOwner",
                        &(SYSTEMD_BUS_NAME,),
                    ),
                )
                .await
            })
            .map_err(|_| "systemd GetNameOwner timed out".to_string())?
            .map_err(|err| err.to_string())?;
        if message
            .header()
            .sender()
            .is_some_and(|sender| sender.as_str() != DBUS_NAME)
        {
            return Err("GetNameOwner reply came from another sender".to_string());
        }
        message
            .body()
            .deserialize::<String>()
            .map_err(|err| err.to_string())
    }

    fn properties_get_all(
        &self,
        owner: &str,
        path: &str,
        interface: &str,
        deadline_monotonic_ns: u64,
    ) -> Result<HashMap<String, OwnedValue>, String> {
        let timeout = self.call_timeout_until(deadline_monotonic_ns)?;
        let message = self
            .runtime
            .block_on(async {
                tokio::time::timeout(
                    timeout,
                    self.connection.call_method(
                        Some(owner),
                        path,
                        Some(PROPERTIES_IFACE),
                        "GetAll",
                        &(interface,),
                    ),
                )
                .await
            })
            .map_err(|_| format!("systemd GetAll({interface}) timed out"))?
            .map_err(|err| err.to_string())?;
        if message
            .header()
            .sender()
            .is_some_and(|sender| sender.as_str() != owner)
        {
            return Err(format!(
                "systemd GetAll({interface}) reply came from another sender"
            ));
        }
        message
            .body()
            .deserialize::<HashMap<String, OwnedValue>>()
            .map_err(|err| format!("systemd properties {interface}: {err}"))
    }

    fn call_manager<T>(
        &self,
        owner: &str,
        method: &str,
        body: &(impl Serialize + DynamicType),
        deadline_monotonic_ns: u64,
    ) -> Result<T, zbus::Error>
    where
        T: serde::de::DeserializeOwned + zbus::zvariant::Type,
    {
        let timeout = self
            .call_timeout_until(deadline_monotonic_ns)
            .map_err(zbus::Error::Failure)?;
        let message = self.runtime.block_on(async {
            match tokio::time::timeout(
                timeout,
                self.connection.call_method(
                    Some(owner),
                    SYSTEMD_MANAGER_PATH,
                    Some(SYSTEMD_MANAGER_IFACE),
                    method,
                    body,
                ),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => Err(zbus::Error::Failure(format!("systemd {method} timed out"))),
            }
        })?;
        if message
            .header()
            .sender()
            .is_some_and(|sender| sender.as_str() != owner)
        {
            return Err(zbus::Error::Failure(format!(
                "systemd {method} reply came from another sender"
            )));
        }
        message
            .body()
            .deserialize::<T>()
            .map_err(|err| zbus::Error::Failure(err.to_string()))
    }
}

impl ServiceManager for DbusServiceManager {
    fn unit_state(&self, unit: &str) -> Result<Option<UnitState>, String> {
        self.unit_state_until(unit, u64::MAX)
    }

    fn unit_state_until(
        &self,
        unit: &str,
        deadline_monotonic_ns: u64,
    ) -> Result<Option<UnitState>, String> {
        let owner = self.resolve_manager_owner(deadline_monotonic_ns)?;
        let unit_path = match self.call_manager::<zbus::zvariant::OwnedObjectPath>(
            &owner,
            "LoadUnit",
            &(unit,),
            deadline_monotonic_ns,
        ) {
            Ok(path) => path.to_string(),
            Err(zbus::Error::MethodError(name, detail, _))
                if name.as_str().contains("NoSuchUnit")
                    || detail.as_deref().is_some_and(|text| {
                        text.contains("not-found") || text.contains("No such")
                    }) =>
            {
                return Ok(None);
            }
            Err(err) => return Err(format!("LoadUnit({unit}): {err}")),
        };
        let unit_props = self.properties_get_all(
            &owner,
            &unit_path,
            SYSTEMD_UNIT_IFACE,
            deadline_monotonic_ns,
        )?;
        let service_props = self
            .properties_get_all(
                &owner,
                &unit_path,
                SYSTEMD_SERVICE_IFACE,
                deadline_monotonic_ns,
            )
            .ok();
        let socket_props = self
            .properties_get_all(
                &owner,
                &unit_path,
                SYSTEMD_SOCKET_IFACE,
                deadline_monotonic_ns,
            )
            .ok();
        if monotonic_now_ns() >= deadline_monotonic_ns {
            return Err("systemd query deadline passed".to_string());
        }
        decode_unit_state(
            unit,
            &unit_props,
            service_props.as_ref(),
            socket_props.as_ref(),
        )
        .map(Some)
    }
}

fn decode_unit_state(
    unit: &str,
    unit_props: &HashMap<String, OwnedValue>,
    service_props: Option<&HashMap<String, OwnedValue>>,
    socket_props: Option<&HashMap<String, OwnedValue>>,
) -> Result<UnitState, String> {
    let load_state = property_string(unit_props, "LoadState")?;
    let active_state = property_string(unit_props, "ActiveState")?;
    let sub_state = property_string(unit_props, "SubState")?;
    let fragment_path = unit_props
        .get("FragmentPath")
        .and_then(|value| String::try_from(value.try_clone().ok()?).ok())
        .filter(|path| !path.is_empty());
    let invocation_id = match unit_props.get("InvocationID") {
        Some(value) => {
            let bytes: Vec<u8> = value
                .try_clone()
                .map_err(|err| format!("InvocationID: {err}"))?
                .try_into()
                .map_err(|err| format!("InvocationID must be ay: {err}"))?;
            (!bytes.is_empty()).then(|| hex_encode(&bytes))
        }
        None => None,
    };
    let main_pid = service_props
        .and_then(|props| props.get("MainPID"))
        .and_then(|value| u32::try_from(value.try_clone().ok()?).ok())
        .filter(|pid| *pid > 0);
    let triggers = property_string_list(unit_props, "Triggers")?;
    let listen = match socket_props {
        Some(props) => property_listen_addresses(props, "Listen")?,
        None => Vec::new(),
    };
    Ok(UnitState {
        unit: unit.to_string(),
        load_state,
        active_state,
        sub_state,
        invocation_id,
        main_pid,
        fragment_path,
        listen,
        triggers,
    })
}

fn property_string(props: &HashMap<String, OwnedValue>, key: &str) -> Result<String, String> {
    let value = props
        .get(key)
        .ok_or_else(|| format!("systemd unit property {key} is missing"))?;
    String::try_from(
        value
            .try_clone()
            .map_err(|err| format!("property {key}: {err}"))?,
    )
    .map_err(|err| format!("property {key} is not a string: {err}"))
}

fn property_listen_addresses(
    props: &HashMap<String, OwnedValue>,
    key: &str,
) -> Result<Vec<String>, String> {
    let Some(value) = props.get(key) else {
        return Ok(Vec::new());
    };
    let cloned = value
        .try_clone()
        .map_err(|err| format!("property {key}: {err}"))?;
    let entries = Vec::<(String, String)>::try_from(cloned)
        .map_err(|err| format!("property {key} must be a(ss): {err}"))?;
    Ok(entries
        .into_iter()
        .map(|(_, address)| address)
        .filter(|address| !address.is_empty())
        .collect())
}

fn property_string_list(
    props: &HashMap<String, OwnedValue>,
    key: &str,
) -> Result<Vec<String>, String> {
    let Some(value) = props.get(key) else {
        return Ok(Vec::new());
    };
    let cloned = value
        .try_clone()
        .map_err(|err| format!("property {key}: {err}"))?;
    Vec::<String>::try_from(cloned).map_err(|err| format!("property {key} must be as: {err}"))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

fn bounded_call_timeout(
    call_timeout: Duration,
    deadline_monotonic_ns: u64,
) -> Result<Duration, String> {
    let now = monotonic_now_ns();
    if now >= deadline_monotonic_ns {
        return Err("systemd query deadline passed".to_string());
    }
    let remaining = Duration::from_nanos(deadline_monotonic_ns - now);
    Ok(remaining.min(call_timeout))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::zvariant::Value;

    fn owned<T: Into<Value<'static>>>(value: T) -> OwnedValue {
        OwnedValue::try_from(value.into()).expect("owned value")
    }

    fn unit_properties(active: &str, sub: &str) -> HashMap<String, OwnedValue> {
        let mut props = HashMap::new();
        props.insert("LoadState".to_string(), owned("loaded"));
        props.insert("ActiveState".to_string(), owned(active.to_string()));
        props.insert("SubState".to_string(), owned(sub.to_string()));
        props.insert("InvocationID".to_string(), owned(vec![0x11u8; 16]));
        props.insert(
            "Triggers".to_string(),
            owned(vec!["seatloomd.service".to_string()]),
        );
        props
    }

    #[test]
    fn decodes_live_systemd_socket_property_shapes_and_running_state() {
        let unit = unit_properties("active", "running");
        let mut socket = HashMap::new();
        socket.insert(
            "Listen".to_string(),
            owned(vec![(
                "SequentialPacket".to_string(),
                "/run/seatloom/seatloomd-logind.sock".to_string(),
            )]),
        );
        let state = decode_unit_state("seatloomd-logind.socket", &unit, None, Some(&socket))
            .expect("decode live systemd properties");
        assert_eq!(state.listen, vec!["/run/seatloom/seatloomd-logind.sock"]);
        assert_eq!(state.triggers, vec!["seatloomd.service"]);
        assert!(state.is_listening_socket());
    }

    #[test]
    fn rejects_wrong_property_shapes_instead_of_silently_dropping_them() {
        let unit = unit_properties("active", "listening");
        let mut socket = HashMap::new();
        socket.insert(
            "Listen".to_string(),
            owned(vec!["/run/seatloom/seatloomd-logind.sock".to_string()]),
        );
        let error = decode_unit_state("seatloomd-logind.socket", &unit, None, Some(&socket))
            .expect_err("Listen must be a(ss)");
        assert!(error.contains("a(ss)"), "{error}");

        let mut wrong_unit = unit_properties("active", "listening");
        wrong_unit.insert(
            "Triggers".to_string(),
            owned(vec![("seatloomd.service".to_string(), String::new())]),
        );
        let error = decode_unit_state("seatloomd-logind.socket", &wrong_unit, None, None)
            .expect_err("Triggers must be as");
        assert!(error.contains("as"), "{error}");
    }

    #[test]
    fn socket_listening_state_covers_activation_and_genuine_loss() {
        for (active, sub, listening) in [
            ("active", "listening", true),
            ("active", "running", true),
            ("activating", "start-pre", false),
            ("active", "dead", false),
            ("failed", "failed", false),
        ] {
            let state = decode_unit_state(
                "seatloomd-logind.socket",
                &unit_properties(active, sub),
                None,
                None,
            )
            .expect("decode state");
            assert_eq!(state.is_listening_socket(), listening, "{active}/{sub}");
        }
    }

    #[test]
    fn call_timeout_is_bounded_by_the_original_absolute_deadline() {
        let now = monotonic_now_ns();
        let bounded = bounded_call_timeout(Duration::from_secs(2), now + 50_000_000)
            .expect("deadline in the future");
        assert!(bounded <= Duration::from_millis(50), "{bounded:?}");
        assert!(bounded > Duration::ZERO);
        let error = bounded_call_timeout(Duration::from_secs(2), now)
            .expect_err("expired deadline must fail before any D-Bus call");
        assert!(error.contains("deadline passed"), "{error}");
        assert_eq!(
            bounded_call_timeout(Duration::from_secs(2), now + 10_000_000_000).unwrap(),
            Duration::from_secs(2)
        );
    }
}
