#![cfg(feature = "experimental-pinned-hub")]

mod support;

use omanest_api::{Error, PinnedHub};
use support::{Certificate, Fixture, invite};

#[test]
fn matching_trust_and_pin_enroll_then_fetch_schema_one_policy() {
    let cert = Certificate::valid();
    let server = Fixture::new(&cert);
    let hub = PinnedHub::new(server.port, &cert.der, &cert.pin()).unwrap();
    let credentials = hub
        .enroll(&invite())
        .expect("matching trust and pin must enroll");
    assert!(server.next().http_bytes > 0);
    assert!(credentials.valid());
    let policy = hub
        .policy(&credentials.token)
        .expect("authenticated policy");
    assert!(server.next().http_bytes > 0);
    assert!(policy.accepts(&credentials.device_id, None));
    assert_eq!(hub.enroll(&invite()).err(), Some(Error::Denied));
    assert!(server.next().http_bytes > 0);
    server.assert_connections(3);
}

#[test]
fn wrong_pin_sends_no_http_and_same_unused_invite_succeeds_afterward() {
    let cert = Certificate::valid();
    let server = Fixture::new(&cert);
    let mut wrong_pin = cert.pin();
    wrong_pin[0] ^= 1;
    let hub = PinnedHub::new(server.port, &cert.der, &wrong_pin).unwrap();
    assert_eq!(hub.enroll(&invite()).err(), Some(Error::Offline));
    assert_eq!(server.next().http_bytes, 0);
    assert_eq!(hub.policy(&"t".repeat(43)).err(), Some(Error::Offline));
    assert_eq!(server.next().http_bytes, 0);
    assert!(!server.redeemed());
    let corrected = PinnedHub::new(server.port, &cert.der, &cert.pin()).unwrap();
    assert!(corrected.enroll(&invite()).is_ok());
    assert!(server.next().http_bytes > 0);
    server.assert_connections(3);
}

#[test]
fn matching_pin_cannot_replace_standard_certificate_verification() {
    for invalid in [
        Certificate::with_validity("127.0.0.2", -1, 1),
        Certificate::with_validity("localhost", -1, 1),
        Certificate::with_validity("127.0.0.1", -2, -1),
        Certificate::with_validity("127.0.0.1", 1, 2),
    ] {
        let server = Fixture::new(&invalid);
        let hub = PinnedHub::new(server.port, &invalid.der, &invalid.pin()).unwrap();
        assert_eq!(hub.enroll(&invite()).err(), Some(Error::Offline));
        assert_eq!(server.next().http_bytes, 0);
        assert_eq!(hub.policy(&"t".repeat(43)).err(), Some(Error::Offline));
        assert_eq!(server.next().http_bytes, 0);
        assert!(!server.redeemed());
        let corrected = Certificate::valid();
        server.replace_certificate(&corrected);
        let hub = PinnedHub::new(server.port, &corrected.der, &corrected.pin()).unwrap();
        assert!(hub.enroll(&invite()).is_ok());
        assert!(server.next().http_bytes > 0);
        server.assert_connections(3);
    }
}

#[test]
fn untrusted_certificate_with_matching_pin_denies_before_http() {
    let cert = Certificate::valid();
    let other = Certificate::valid();
    let server = Fixture::new(&cert);
    let hub = PinnedHub::new(server.port, &other.der, &cert.pin()).unwrap();
    assert_eq!(hub.enroll(&invite()).err(), Some(Error::Offline));
    assert_eq!(server.next().http_bytes, 0);
    assert_eq!(hub.policy(&"t".repeat(43)).err(), Some(Error::Offline));
    assert_eq!(server.next().http_bytes, 0);
    assert!(!server.redeemed());
    let corrected = PinnedHub::new(server.port, &cert.der, &cert.pin()).unwrap();
    assert!(corrected.enroll(&invite()).is_ok());
    assert!(server.next().http_bytes > 0);
    server.assert_connections(3);
}

#[test]
fn root_ca_trust_requires_the_leaf_der_pin_not_the_root_pin() {
    use sha2::{Digest, Sha256};
    let (root, cert) = Certificate::root_signed();
    let server = Fixture::new(&cert);
    let wrong: [u8; 32] = Sha256::digest(&root).into();
    let hub = PinnedHub::new(server.port, &root, &wrong).unwrap();
    assert_eq!(hub.enroll(&invite()).err(), Some(Error::Offline));
    assert_eq!(server.next().http_bytes, 0);
    assert!(!server.redeemed());
    let hub = PinnedHub::new(server.port, &root, &cert.pin()).unwrap();
    assert!(hub.enroll(&invite()).is_ok());
    assert!(server.next().http_bytes > 0);
    server.assert_connections(2);
}

#[test]
fn tls12_and_tls13_require_real_handshake_signatures_before_http() {
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let mut cert = Certificate::valid();
        cert.protocol(version, true);
        let server = Fixture::new(&cert);
        let hub = PinnedHub::new(server.port, &cert.der, &cert.pin()).unwrap();
        assert_eq!(hub.enroll(&invite()).err(), Some(Error::Offline));
        assert_eq!(server.next().http_bytes, 0);
        assert!(!server.redeemed());
        cert.protocol(version, false);
        server.replace_certificate(&cert);
        assert!(hub.enroll(&invite()).is_ok());
        assert!(server.next().http_bytes > 0);
        server.assert_connections(2);
    }
}

#[test]
fn every_policy_connection_rechecks_the_certificate_without_preflight_or_fallback() {
    let cert = Certificate::valid();
    let server = Fixture::new(&cert);
    let hub = PinnedHub::new(server.port, &cert.der, &cert.pin()).unwrap();
    let credentials = hub.enroll(&invite()).unwrap();
    assert!(server.next().http_bytes > 0);
    server.assert_connections(1);
    let other = Certificate::valid();
    server.replace_certificate(&other);
    assert_eq!(hub.policy(&credentials.token).err(), Some(Error::Offline));
    assert_eq!(server.next().http_bytes, 0);
    server.replace_certificate(&cert);
    assert!(hub.policy(&credentials.token).is_ok());
    assert!(server.next().http_bytes > 0);
    server.assert_connections(3);
}

#[test]
fn invalid_configuration_and_secrets_never_connect() {
    let cert = Certificate::valid();
    let server = Fixture::new(&cert);
    for pin in [vec![], vec![0; 31], vec![0; 33], vec![b'a'; 64]] {
        assert_eq!(
            PinnedHub::new(server.port, &cert.der, &pin).err(),
            Some(Error::Invalid)
        );
    }
    for der in [vec![], vec![0; 32], b"-----BEGIN CERTIFICATE-----".to_vec()] {
        assert_eq!(
            PinnedHub::new(server.port, &der, &cert.pin()).err(),
            Some(Error::Invalid)
        );
    }
    assert_eq!(
        PinnedHub::new(0, &cert.der, &cert.pin()).err(),
        Some(Error::Invalid)
    );
    let hub = PinnedHub::new(server.port, &cert.der, &cert.pin()).unwrap();
    for secret in ["", "invalid", &"!".repeat(43), &"a\r\n".repeat(15)] {
        assert_eq!(hub.enroll(secret).err(), Some(Error::Invalid));
        assert_eq!(hub.policy(secret).err(), Some(Error::Invalid));
    }
    server.assert_no_connection();
    assert!(!server.redeemed());
    assert!(hub.enroll(&invite()).is_ok());
    assert!(server.next().http_bytes > 0);
    server.assert_connections(1);
}

#[test]
fn redirects_never_replay_invitation_or_token_at_any_destination() {
    use support::Reply;
    let cert = Certificate::valid();
    let server = Fixture::new(&cert);
    // Sharing a cert makes the alternate TLS origin otherwise fully trusted.
    let alternate = Fixture::new(&cert);
    let plain = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    plain.set_nonblocking(true).unwrap();
    let hub = PinnedHub::new(server.port, &cert.der, &cert.pin()).unwrap();
    let destinations = [
        format!("https://127.0.0.1:{}/api/enroll", alternate.port),
        format!(
            "http://127.0.0.1:{}/api/enroll",
            plain.local_addr().unwrap().port()
        ),
        format!("https://localhost:{}/api/enroll", alternate.port),
        format!("https://127.0.0.1:{}/another-path", server.port),
        "/another-path".to_owned(),
    ];
    let mut requests = 0;
    for status in [301, 302, 303, 307, 308] {
        for destination in &destinations {
            server.reply(Reply::Redirect(status, destination.clone()));
            assert_eq!(hub.enroll(&invite()).err(), Some(Error::Invalid));
            assert!(server.next().http_bytes > 0);
            assert_eq!(hub.policy(&"t".repeat(43)).err(), Some(Error::Invalid));
            assert!(server.next().http_bytes > 0);
            requests += 2;
            server.assert_connections(requests);
        }
    }
    alternate.assert_no_connection();
    assert_eq!(
        plain.accept().err().unwrap().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(!server.redeemed());
    server.reply(Reply::Normal);
    assert!(hub.enroll(&invite()).is_ok());
    assert!(server.next().http_bytes > 0);
    server.assert_connections(requests + 1);
}

#[test]
fn errors_and_dropped_requests_never_retry_and_responses_are_bounded() {
    use support::Reply;
    let cert = Certificate::valid();
    let server = Fixture::new(&cert);
    let hub = PinnedHub::new(server.port, &cert.der, &cert.pin()).unwrap();
    let credentials =
        serde_json::json!({"deviceId": "d".repeat(43), "token": "t".repeat(43)}).to_string();
    let cases = [
        (Reply::Disconnect, Error::Offline),
        (Reply::Fixed(503, "{}".into()), Error::Offline),
        (Reply::Fixed(429, "{}".into()), Error::Invalid),
        (Reply::Fixed(401, "{}".into()), Error::Denied),
        (Reply::Fixed(403, "{}".into()), Error::Denied),
        (Reply::Fixed(200, "{}".into()), Error::Invalid),
        (Reply::Fixed(200, "not-json".into()), Error::Invalid),
        (
            Reply::Fixed(
                200,
                format!("{{\"deviceId\":\"bad\",\"token\":\"{}\"}}", "t".repeat(43)),
            ),
            Error::Invalid,
        ),
        (
            // Valid JSON beyond the limit would succeed if the cap were removed.
            Reply::Fixed(200, format!("{credentials}{}", " ".repeat(1024 * 1024))),
            Error::Invalid,
        ),
    ];
    let count = cases.len();
    for (index, (reply, error)) in cases.into_iter().enumerate() {
        server.reply(reply);
        assert_eq!(hub.enroll(&invite()).err(), Some(error));
        assert!(server.next().http_bytes > 0);
        server.assert_connections(index + 1);
    }
    server.reply(Reply::Fixed(
        200,
        format!(
            "{credentials}{}",
            " ".repeat(1024 * 1024 - credentials.len())
        ),
    ));
    assert!(hub.enroll(&invite()).is_ok());
    assert!(server.next().http_bytes > 0);
    server.assert_connections(count + 1);
}

#[test]
fn proxy_environment_cannot_receive_invitation_or_token() {
    use std::{
        process::Command,
        thread,
        time::{Duration, Instant},
    };
    let sink = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sink.set_nonblocking(true).unwrap();
    let address = format!("http://127.0.0.1:{}", sink.local_addr().unwrap().port());
    // Child-only environment avoids unsafe process-wide mutation in parallel tests.
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "proxy_environment_child", "--test-threads=1"])
        .env("OMANEST_PINNED_PROXY_TEST_CHILD", "1")
        .env("NO_PROXY", "")
        .env("no_proxy", "");
    for variable in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        command.env(variable, &address);
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("proxy subprocess exceeded deadline");
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        sink.accept().err().unwrap().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn proxy_environment_child() {
    if std::env::var_os("OMANEST_PINNED_PROXY_TEST_CHILD").is_none() {
        return;
    }
    matching_trust_and_pin_enroll_then_fetch_schema_one_policy();
    wrong_pin_sends_no_http_and_same_unused_invite_succeeds_afterward();
}
