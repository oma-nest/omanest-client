//! Preview transport: fixed loopback authority, no proxy, redirects or applied-policy ACKs.
#[cfg(feature = "experimental-pinned-hub")]
mod pinned;
pub mod preview;
use omanest_core::Policy;
#[cfg(feature = "experimental-pinned-hub")]
pub use pinned::PinnedHub;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::time::Duration;
use ureq::{Agent, Body, http::Response};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    Offline,
    Invalid,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Credentials {
    pub device_id: String,
    pub token: String,
}
fn key(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}
impl Credentials {
    pub fn valid(&self) -> bool {
        key(&self.device_id) && key(&self.token)
    }
}
pub struct Hub {
    agent: Agent,
    base: String,
}

// Independent of the unchanged schema-1 policy and its edit revisions.
// Strict decoding rejects a legacy body, missing/duplicate fields and extensions.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WebsiteModeEnvelope {
    wire_version: u32,
    website_mode: String,
    policy: Policy,
}
fn decode<T: DeserializeOwned>(res: Result<Response<Body>, ureq::Error>) -> Result<T, Error> {
    let mut r = res.map_err(|_| Error::Offline)?;
    match r.status().as_u16() {
        200 => {
            let bytes = r
                .body_mut()
                .with_config()
                .limit(1024 * 1024)
                .read_to_vec()
                .map_err(|_| Error::Invalid)?;
            serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)
        }
        401 | 403 => Err(Error::Denied),
        500..=599 => Err(Error::Offline),
        _ => Err(Error::Invalid),
    }
}
impl Hub {
    pub fn new(port: u16) -> Self {
        let config = Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(5)))
            .build();
        Self {
            agent: config.into(),
            base: format!("http://127.0.0.1:{port}"),
        }
    }
    pub fn enroll(&self, invite: &str) -> Result<Credentials, Error> {
        if !key(invite) {
            return Err(Error::Invalid);
        }
        let body = serde_json::json!({"invite":invite}).to_string();
        let cred: Credentials = decode(
            self.agent
                .post(format!("{}/api/enroll", self.base))
                .header("Content-Type", "application/json")
                .send(body.as_str()),
        )?;
        if !cred.valid() {
            return Err(Error::Invalid);
        }
        Ok(cred)
    }
    pub fn policy(&self, token: &str) -> Result<Policy, Error> {
        if !key(token) {
            return Err(Error::Invalid);
        }
        decode(
            self.agent
                .get(format!("{}/api/policy", self.base))
                .header("Authorization", format!("Bearer {token}"))
                .call(),
        )
    }
    pub fn healthy(&self) -> bool {
        let res: Result<serde_json::Value, _> =
            decode(self.agent.get(format!("{}/healthz", self.base)).call());
        res.is_ok_and(|v| v["status"] == "ok")
    }
    /// Opt-in unsigned preview: approved-only means allowed_hosts lists approved
    /// entries, including zero entries for an empty list. This supplies no
    /// browser matching/enforcement. Never fall back to the legacy endpoint.
    /// The caller must still validate device identity and revision history.
    pub fn policy_website_mode(&self, token: &str) -> Result<Policy, Error> {
        if !key(token) {
            return Err(Error::Invalid);
        }
        let envelope: WebsiteModeEnvelope = decode(
            self.agent
                .get(format!("{}/api/policy?format=website-mode-v1", self.base))
                .header("Authorization", format!("Bearer {token}"))
                .call(),
        )?;
        if envelope.wire_version != 1 || envelope.website_mode != "approved-only" {
            return Err(Error::Invalid);
        }
        Ok(envelope.policy)
    }
    /// Complete unsigned preview set for the bearer device, never a trusted input.
    pub fn preview_approvals(&self, token: &str) -> Result<preview::PreviewApprovals, Error> {
        if !key(token) {
            return Err(Error::Invalid);
        }
        decode(
            self.agent
                .get(format!("{}/api/uid-approvals", self.base))
                .header("Authorization", format!("Bearer {token}"))
                .call(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };
    fn endpoint(status: &'static str, body: &'static str) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0; 4096];
            let _ = s.read(&mut buf).unwrap();
            write!(
                s,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        port
    }
    #[test]
    fn refuses_redirects_and_distinguishes_auth_from_outages() {
        for (status, error) in [
            ("401 Unauthorized", Error::Denied),
            ("503 Unavailable", Error::Offline),
            ("302 Found\r\nLocation: http://127.0.0.1:1", Error::Invalid),
            ("200 OK", Error::Invalid),
        ] {
            let hub = Hub::new(endpoint(status, "not a policy"));
            assert_eq!(hub.policy(&"d".repeat(43)).err(), Some(error));
        }
    }
    #[test]
    fn invalid_secrets_are_rejected_before_network_io() {
        let h = Hub::new(1);
        assert_eq!(h.enroll("bad").err(), Some(Error::Invalid));
        assert_eq!(h.policy(&"!".repeat(43)).err(), Some(Error::Invalid));
    }
}
