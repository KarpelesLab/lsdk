//! Secure channel with the HSM ("scriptrunner") over a websocket.
//!
//! Genuine check, app install / uninstall and firmware updates are all driven
//! by the HSM: it opens a secure channel with the device and streams the APDUs
//! to run. The client only relays them:
//!
//! * `{"query":"exchange","nonce":n,"data":"<apdu hex>"}`: send the APDU,
//!   reply `{"nonce":n,"response":"success"|"error","data":"<resp hex>"}`
//! * `{"query":"bulk","data":["<apdu hex>",...]}`: close the socket and
//!   send every APDU to the device
//! * `{"query":"success","result":...}`: done, with an optional result
//! * `{"query":"error","data":"..."}` / `{"query":"warning","data":"..."}`

use serde::Deserialize;
use serde_json::Value;

use crate::apdu::{Response, StatusWord};
use crate::error::{Error, Result};
use crate::transport::Transport;

mod ws;
use ws::{SessionSocket, WsConn};

/// Default HSM websocket base URL.
pub const DEFAULT_BASE_URL: &str = "wss://scriptrunner.api.live.ledger.com/update";

/// Events reported while a secure channel session runs.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(tag = "type", rename_all = "camelCase"))]
pub enum HsmEvent {
    /// What the session installs: the HSM script's internal name (e.g.
    /// `nanos/1.4.2/fw_1.3.1/upgrade_osu_1.4.2`, `mcu 1.7`).
    Installing { name: String },
    /// Websocket connected.
    Opened,
    /// The device is asking the user to allow the secure channel ("allow manager").
    PermissionRequested,
    /// The user allowed the secure channel.
    PermissionGranted,
    /// One APDU exchanged with the device on behalf of the HSM.
    Exchange {
        #[cfg_attr(feature = "serde", serde(serialize_with = "ser_hex"))]
        apdu: Vec<u8>,
        status: u16,
    },
    /// Bulk phase progress (`index` APDUs out of `total` sent; `bytes` out
    /// of `total_bytes` APDU data bytes, i.e. without the 5-byte headers).
    Progress {
        index: usize,
        total: usize,
        bytes: usize,
        #[cfg_attr(feature = "serde", serde(rename = "totalBytes"))]
        total_bytes: usize,
    },
    /// Warning from the HSM.
    Warning { message: String },
}

#[cfg(feature = "serde")]
fn ser_hex<S: serde::Serializer>(v: &[u8], s: S) -> core::result::Result<S::Ok, S::Error> {
    s.serialize_str(&hex::encode(v))
}

impl HsmEvent {
    /// Progress in `0.0..=1.0`, for progress events.
    pub fn progress(&self) -> Option<f64> {
        match self {
            HsmEvent::Progress { index, total, .. } if *total > 0 => {
                Some(*index as f64 / *total as f64)
            }
            _ => None,
        }
    }
}

#[derive(Deserialize)]
struct InMessage {
    query: String,
    #[serde(default)]
    nonce: Option<Value>,
    #[serde(default)]
    data: Option<Value>,
    #[serde(default)]
    result: Option<Value>,
}

/// Turn a device status met during a secure channel session into an error.
fn map_device_error(sw: StatusWord) -> Error {
    match sw.0 {
        _ if sw.is_refused() => Error::UserRefused,
        0x5515 => Error::Locked,
        0x6615 | 0x6616 => Error::App(format!(
            "the device refused a secure command ({sw}): make sure it is set up, unlocked \
             (PIN entered) and on the dashboard, then retry"
        )),
        0x6a84 | 0x5102 => Error::App("not enough space on the device".into()),
        // The vendor certificate chain is refused: a custom CA is installed,
        // which disables vendor-managed operations.
        0x6804 => Error::App(format!(
            "the device refused the vendor's certificate ({sw}). This happens when a custom CA is installed: \
             while it is present, vendor operations (app install / uninstall from the catalog, genuine check, \
             firmware update) are disabled. Sideloading with your CA still works. To use vendor operations, \
             remove the CA in recovery mode (lsdk ca remove, or Advanced > Developer > Remove CA)."
        )),
        _ => Error::Status(sw),
    }
}

/// Build an HSM URL: `base + path + ?k=v&...` (values percent-encoded).
pub fn build_url(base: &str, path: &str, params: &[(&str, &str)]) -> String {
    let mut url = format!("{}{}", base.trim_end_matches('/'), path);
    for (i, (k, v)) in params.iter().enumerate() {
        url.push(if i == 0 { '?' } else { '&' });
        url.push_str(&percent_encode(k));
        url.push('=');
        url.push_str(&percent_encode(v));
    }
    url
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Result of a secure channel session.
#[derive(Clone, Debug, Default)]
pub struct HsmOutcome {
    /// Payload of the final `success` message, if any.
    pub result: Option<Value>,
    /// Whether the session ended with a bulk phase.
    pub bulk: bool,
}

/// Run a secure channel session at `url`, relaying APDUs to `transport`.
pub async fn run<T: Transport + ?Sized>(
    transport: &T,
    url: &str,
    on_event: &mut dyn FnMut(HsmEvent),
) -> Result<HsmOutcome> {
    run_inner(
        transport,
        &mut WsConn::connect(url).await?,
        on_event,
        Session::Normal,
    )
    .await
}

/// Like [`run`], but answers an empty successful response with `"9000"`
/// the way blue-loader-python does. Scripts written for that client (such as
/// `/endorse`) reject an empty reply with "Invalid status".
pub async fn run_legacy<T: Transport + ?Sized>(
    transport: &T,
    url: &str,
    on_event: &mut dyn FnMut(HsmEvent),
) -> Result<HsmOutcome> {
    run_inner(
        transport,
        &mut WsConn::connect(url).await?,
        on_event,
        Session::Legacy,
    )
    .await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Session {
    Normal,
    Legacy,
    Firmware,
}

/// Only for firmware steps followed by a fresh device state check. A reboot
/// may lose the last reply after the device accepted the preceding blocks.
#[cfg(feature = "manager-api")]
pub(crate) async fn run_firmware<T: Transport + ?Sized>(
    transport: &T,
    url: &str,
    on_event: &mut dyn FnMut(HsmEvent),
) -> Result<()> {
    run_inner(
        transport,
        &mut WsConn::connect(url).await?,
        on_event,
        Session::Firmware,
    )
    .await?;
    Ok(())
}

async fn run_inner<T: Transport + ?Sized>(
    transport: &T,
    ws: &mut impl SessionSocket,
    on_event: &mut dyn FnMut(HsmEvent),
    session: Session,
) -> Result<HsmOutcome> {
    on_event(HsmEvent::Opened);
    // An error from the device is only fatal if the HSM hangs up right after.
    let mut device_error: Option<Error> = None;

    loop {
        let Some(text) = ws.recv().await? else {
            return Err(device_error
                .unwrap_or_else(|| Error::WebSocket("connection closed unexpectedly".into())));
        };
        device_error = None;
        let msg: InMessage = serde_json::from_str(&text)
            .map_err(|e| Error::Hsm(format!("invalid message from HSM: {e}: {text}")))?;

        match msg.query.as_str() {
            "exchange" => {
                let data = msg
                    .data
                    .as_ref()
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let apdu =
                    hex::decode(data).map_err(|e| Error::Hsm(format!("bad APDU hex: {e}")))?;
                if apdu.len() < 5 {
                    return Err(Error::Hsm(format!("invalid APDU from HSM: {data}")));
                }
                // ENDORSE_SET_COMMIT stores the pending key with whatever
                // certificate it gets, without checking it: an empty one
                // leaves the slot unusable until an endorsement reset.
                if apdu[0] == 0xe0 && apdu[1] == 0xc2 && apdu[4] == 0 {
                    ws.close().await;
                    return Err(Error::Hsm(
                        "the HSM sent an endorsement commit without a certificate; \
                         not forwarded to the device"
                            .into(),
                    ));
                }
                let asks_permission = apdu[0] == 0xe0 && apdu[1] == 0x51;
                if asks_permission {
                    on_event(HsmEvent::PermissionRequested);
                }
                let resp = Response::from_raw(transport.exchange(&apdu).await?)?;
                on_event(HsmEvent::Exchange {
                    apdu,
                    status: resp.sw.0,
                });
                let response = match resp.sw {
                    StatusWord::OK => "success",
                    StatusWord::LOCKED_DEVICE => return Err(Error::Locked),
                    sw if asks_permission && sw.is_refused() => return Err(Error::UserRefused),
                    sw => {
                        device_error = Some(map_device_error(sw));
                        "error"
                    }
                };
                if asks_permission && resp.sw.is_ok() {
                    on_event(HsmEvent::PermissionGranted);
                }
                let reply = serde_json::json!({
                    "nonce": msg.nonce.unwrap_or(Value::Null),
                    "response": response,
                    "data": if session == Session::Legacy && resp.data.is_empty() && resp.sw.is_ok() {
                        "9000".to_owned()
                    } else {
                        hex::encode(&resp.data)
                    },
                });
                ws.send(reply.to_string()).await?;
            }
            "bulk" => {
                ws.close().await;
                send_bulk(transport, msg.data, session, on_event).await?;
                return Ok(HsmOutcome {
                    result: None,
                    bulk: true,
                });
            }
            "success" => {
                let result = msg.result.or(msg.data).filter(|v| !v.is_null());
                ws.close().await;
                return Ok(HsmOutcome {
                    result,
                    bulk: false,
                });
            }
            "error" => {
                ws.close().await;
                let data = msg.data.map(|v| match v {
                    Value::String(s) => s,
                    v => v.to_string(),
                });
                return Err(Error::Hsm(data.unwrap_or_else(|| "unknown error".into())));
            }
            "warning" => {
                let message = msg.data.map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| v.to_string())
                });
                on_event(HsmEvent::Warning {
                    message: message.unwrap_or_default(),
                });
            }
            _ => {}
        }
    }
}

async fn send_bulk<T: Transport + ?Sized>(
    transport: &T,
    data: Option<Value>,
    session: Session,
    on_event: &mut dyn FnMut(HsmEvent),
) -> Result<()> {
    let list: Vec<Vec<u8>> = data
        .as_ref()
        .and_then(Value::as_array)
        .ok_or_else(|| Error::Hsm("invalid bulk payload".into()))?
        .iter()
        .map(|value| {
            let hex = value
                .as_str()
                .ok_or_else(|| Error::Hsm("invalid bulk APDU".into()))?;
            hex::decode(hex).map_err(|e| Error::Hsm(format!("bad bulk APDU hex: {e}")))
        })
        .collect::<Result<_>>()?;
    if list.is_empty() || list.iter().any(|a| a.len() < 5) {
        return Err(Error::Hsm("empty or truncated bulk transfer".into()));
    }
    let total = list.len();
    let data_len = |a: &Vec<u8>| a.len().saturating_sub(5);
    let total_bytes = list.iter().map(data_len).sum();
    let mut bytes = 0;
    on_event(HsmEvent::Progress {
        index: 0,
        total,
        bytes,
        total_bytes,
    });
    for (i, apdu) in list.iter().enumerate() {
        let raw = match transport.exchange(apdu).await {
            Err(Error::Disconnected) if session == Session::Firmware && i > 0 && i + 1 == total => {
                on_event(HsmEvent::Warning {
                    message: "lost final firmware reply, verify the device after reboot".into(),
                });
                return Ok(());
            }
            result => result?,
        };
        let resp = Response::from_raw(raw)?;
        on_event(HsmEvent::Exchange {
            apdu: apdu.clone(),
            status: resp.sw.0,
        });
        if !resp.sw.is_ok() {
            let e = map_device_error(resp.sw);
            return Err(Error::Hsm(format!(
                "{e} at bulk APDU {}/{total} ({}...)",
                i + 1,
                hex::encode(&apdu[..apdu.len().min(5)])
            )));
        }
        bytes += data_len(apdu);
        on_event(HsmEvent::Progress {
            index: i + 1,
            total,
            bytes,
            total_bytes,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DisconnectAt {
        index: usize,
        calls: std::cell::Cell<usize>,
    }

    impl Transport for DisconnectAt {
        async fn exchange(&self, _: &[u8]) -> Result<Vec<u8>> {
            let i = self.calls.get();
            self.calls.set(i + 1);
            if i == self.index {
                Err(Error::Disconnected)
            } else {
                Ok(vec![0x90, 0])
            }
        }
    }

    #[derive(Default)]
    struct Script {
        queries: std::collections::VecDeque<Value>,
        replies: Vec<Value>,
        closed: bool,
    }

    impl SessionSocket for Script {
        async fn recv(&mut self) -> Result<Option<String>> {
            assert!(!self.closed);
            Ok(self.queries.pop_front().map(|msg| msg.to_string()))
        }

        async fn send(&mut self, reply: String) -> Result<()> {
            assert!(!self.closed);
            self.replies.push(serde_json::from_str(&reply)?);
            Ok(())
        }

        async fn close(&mut self) {
            self.closed = true;
        }
    }

    #[tokio::test]
    async fn only_a_firmware_reboot_can_lose_the_last_reply() {
        use serde_json::json;
        for (session, index) in [
            (Session::Firmware, 0), // lost permission reply
            (Session::Firmware, 1), // lost first block
            (Session::Firmware, 2), // interrupted mid-transfer
            (Session::Normal, 3),
            (Session::Legacy, 3),
            (Session::Firmware, 3),
            (Session::Firmware, 4), // complete transfer
        ] {
            let mut ws = Script {
                queries: [
                    json!({"query":"exchange", "nonce":42, "data":"e051000000"}),
                    json!({"query":"bulk", "data":["e000000000","e001000000","e002000000"]}),
                ]
                .into(),
                ..Default::default()
            };
            let t = DisconnectAt {
                index,
                calls: Default::default(),
            };
            let mut events = Vec::new();
            let result = run_inner(&t, &mut ws, &mut |ev| events.push(ev), session).await;
            let reboot = session == Session::Firmware && index == 3;
            let completed = index == 4;
            if reboot || completed {
                assert!(result.unwrap().bulk);
            } else {
                assert!(matches!(result, Err(Error::Disconnected)));
            }
            assert_eq!(
                events
                    .iter()
                    .any(|ev| matches!(ev, HsmEvent::Warning { .. })),
                reboot
            );
            assert_eq!(
                events.iter().any(|ev| ev.progress() == Some(1.0)),
                completed
            );
            assert_eq!(t.calls.get(), (index + 1).min(4));
            if index == 0 {
                assert!(ws.replies.is_empty());
                assert_eq!(ws.queries.len(), 1);
                assert!(matches!(events.last(), Some(HsmEvent::PermissionRequested)));
            } else {
                assert!(ws.closed);
                let data = if session == Session::Legacy {
                    "9000"
                } else {
                    ""
                };
                assert_eq!(
                    ws.replies,
                    [json!({"response":"success","nonce":42,"data":data})]
                );
            }
        }
    }

    #[tokio::test]
    async fn interrupted_hsm_socket_never_implies_a_reboot() {
        let mut ws = Script {
            queries: [serde_json::json!({"query":"exchange", "nonce":1, "data":"e051000000"})]
                .into(),
            ..Default::default()
        };
        let t = DisconnectAt {
            index: usize::MAX,
            calls: Default::default(),
        };
        let result = run_inner(&t, &mut ws, &mut |_| {}, Session::Firmware).await;
        assert!(matches!(result, Err(Error::WebSocket(_))));
        assert_eq!(t.calls.get(), 1);
    }

    #[tokio::test]
    async fn malformed_bulk_does_not_send_partial_data() {
        let t = DisconnectAt {
            index: usize::MAX,
            calls: Default::default(),
        };
        for blocks in [
            serde_json::json!([]),
            serde_json::json!(["e000000000", null]),
            serde_json::json!(["e000000000", "01"]),
        ] {
            assert!(
                send_bulk(&t, Some(blocks), Session::Firmware, &mut |_| {})
                    .await
                    .is_err()
            );
        }
        assert_eq!(t.calls.get(), 0);
    }

    #[test]
    fn url() {
        let u = build_url(
            DEFAULT_BASE_URL,
            "/install",
            &[
                ("targetId", "856686596"),
                ("firmware", "nanos+/1.4.1/app 1"),
            ],
        );
        assert_eq!(
            u,
            "wss://scriptrunner.api.live.ledger.com/update/install?targetId=856686596&firmware=nanos%2B%2F1.4.1%2Fapp%201"
        );
    }
}
