use neotales_vaults::azure::{AzureCredential, AzureDriver, Config, ManagedIdentityConfig};
use neotales_vaults::{Client, ErrorKind, SecretValue};
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
    time::Duration,
};

fn read_http_request(mut stream: std::net::TcpStream) -> (String, std::net::TcpStream) {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut all = Vec::new();
    let mut buf = [0u8; 4096];
    let end = loop {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
        if let Some(pos) = all.windows(4).position(|part| part == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8_lossy(&all[..end]);
    let length = headers
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while all.len() < end + length {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
    }
    (String::from_utf8_lossy(&all).into_owned(), stream)
}

fn send_http(mut stream: std::net::TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        401 => "Unauthorized",
        403 => "Forbidden",
        _ => "Error",
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}

#[test]
fn rejects_invalid_credentials_before_network() {
    assert_eq!(
        AzureDriver::new(Config {
            vault: "v".into(),
            address: "https://example.vault.azure.net".into(),
            credential: AzureCredential::Chain(vec![]),
            allow_http_loopback: false,
        })
        .err()
        .unwrap()
        .kind,
        ErrorKind::InvalidInput
    );

    assert_eq!(
        AzureDriver::new(Config {
            vault: "v".into(),
            address: "https://example.vault.azure.net".into(),
            credential: AzureCredential::ClientSecret {
                tenant_id: "tenant/bad".into(),
                client_id: "cid".into(),
                client_secret: SecretValue::new(b"sec".to_vec()),
                authority: None,
            },
            allow_http_loopback: false,
        })
        .err()
        .unwrap()
        .kind,
        ErrorKind::InvalidInput
    );

    assert_eq!(
        AzureDriver::new(Config::managed_identity(
            "v",
            "https://example.vault.azure.net",
            ManagedIdentityConfig {
                client_id: Some("a".into()),
                resource_id: Some("b".into()),
                ..ManagedIdentityConfig::default()
            }
        ))
        .err()
        .unwrap()
        .kind,
        ErrorKind::InvalidInput
    );

    assert_eq!(
        AzureDriver::new(Config {
            vault: "v".into(),
            address: "https://example.vault.azure.net".into(),
            credential: AzureCredential::ClientSecret {
                tenant_id: "tenant".into(),
                client_id: "cid".into(),
                client_secret: SecretValue::new(b"sec".to_vec()),
                authority: Some("http://127.0.0.1:9000".into()),
            },
            allow_http_loopback: false,
        })
        .err()
        .unwrap()
        .kind,
        ErrorKind::InvalidInput
    );
}

#[test]
fn client_secret_caches_token_and_refreshes_once_on_401() {
    let auth_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let authority = format!("http://{}", auth_listener.local_addr().unwrap());

    let kv_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let kv_addr = format!("http://{}", kv_listener.local_addr().unwrap());

    let auth_worker = thread::spawn(move || {
        let mut token_requests = Vec::new();
        for token in ["token-one", "token-two"] {
            let (stream, _) = auth_listener.accept().unwrap();
            let (req, stream) = read_http_request(stream);
            token_requests.push(req);
            send_http(
                stream,
                200,
                &format!(r#"{{"token_type":"Bearer","expires_in":3600,"access_token":"{token}"}}"#),
            );
        }
        token_requests
    });

    let kv_origin = kv_addr.clone();
    let kv_worker = thread::spawn(move || {
        let mut requests = Vec::new();
        // 1st GET uses token-one -> 200
        let (stream, _) = kv_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        requests.push(req);
        send_http(
            stream,
            200,
            &format!(r#"{{"id":"{kv_origin}/secrets/s1/v1","value":"secret-a"}}"#),
        );
        // 2nd GET reuses cached token-one -> 200 (still only 1 Entra call!)
        let (stream, _) = kv_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        requests.push(req);
        send_http(
            stream,
            200,
            &format!(r#"{{"id":"{kv_origin}/secrets/s2/v1","value":"secret-b"}}"#),
        );
        // 3rd GET sends cached token-one -> server responds 401 -> driver refreshes -> retries with token-two
        let (stream, _) = kv_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        requests.push(req);
        send_http(stream, 401, r#"{"error":{"code":"Unauthorized"}}"#);

        let (stream, _) = kv_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        requests.push(req);
        send_http(
            stream,
            200,
            &format!(r#"{{"id":"{kv_origin}/secrets/s3/v1","value":"secret-c"}}"#),
        );
        requests
    });

    let client = Client::new(
        AzureDriver::new(Config {
            vault: "v".into(),
            address: kv_addr,
            credential: AzureCredential::ClientSecret {
                tenant_id: "tenant-123".into(),
                client_id: "client-456".into(),
                client_secret: SecretValue::new(b"secret-789".to_vec()),
                authority: Some(authority),
            },
            allow_http_loopback: true,
        })
        .unwrap(),
    );

    assert_eq!(client.get("v", "s1").unwrap().value.expose(), b"secret-a");
    assert_eq!(client.get("v", "s2").unwrap().value.expose(), b"secret-b");
    assert_eq!(client.get("v", "s3").unwrap().value.expose(), b"secret-c");

    let auth_reqs = auth_worker.join().unwrap();
    let kv_reqs = kv_worker.join().unwrap();
    assert_eq!(auth_reqs.len(), 2);
    assert!(auth_reqs[0].starts_with("POST /tenant-123/oauth2/v2.0/token "));
    assert!(auth_reqs[0].contains("grant_type=client_credentials"));
    assert!(auth_reqs[0].contains("client_id=client-456"));
    assert!(auth_reqs[0].contains("client_secret=secret-789"));
    assert!(auth_reqs[0].contains("scope=https%3A%2F%2Fvault.azure.net%2F.default"));

    assert!(
        kv_reqs[0]
            .to_ascii_lowercase()
            .contains("authorization: bearer token-one")
    );
    assert!(
        kv_reqs[1]
            .to_ascii_lowercase()
            .contains("authorization: bearer token-one")
    );
    assert!(
        kv_reqs[2]
            .to_ascii_lowercase()
            .contains("authorization: bearer token-one")
    );
    assert!(
        kv_reqs[3]
            .to_ascii_lowercase()
            .contains("authorization: bearer token-two")
    );
}

#[test]
fn managed_identity_imds_and_app_service_and_workload_identity_work() {
    // 1. IMDS
    let imds_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let imds_url = format!(
        "http://{}/metadata/identity/oauth2/token",
        imds_listener.local_addr().unwrap()
    );
    let kv_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let kv_addr = format!("http://{}", kv_listener.local_addr().unwrap());
    let kv_origin = kv_addr.clone();

    let imds_worker = thread::spawn(move || {
        let (stream, _) = imds_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        send_http(
            stream,
            200,
            r#"{"access_token":"imds-tok","expires_in":3600}"#,
        );
        req
    });
    let kv_worker = thread::spawn(move || {
        let (stream, _) = kv_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        send_http(
            stream,
            200,
            &format!(r#"{{"id":"{kv_origin}/secrets/s/1","value":"ok"}}"#),
        );
        req
    });
    let client = Client::new(
        AzureDriver::new(Config {
            vault: "v".into(),
            address: kv_addr,
            credential: AzureCredential::ManagedIdentity(ManagedIdentityConfig {
                client_id: Some("uami-1".into()),
                imds_endpoint: Some(imds_url),
                ..ManagedIdentityConfig::default()
            }),
            allow_http_loopback: true,
        })
        .unwrap(),
    );
    assert_eq!(client.get("v", "s").unwrap().value.expose(), b"ok");
    let imds_req = imds_worker.join().unwrap();
    let kv_req = kv_worker.join().unwrap();
    assert!(imds_req.contains("api-version=2018-02-01"));
    assert!(imds_req.contains("resource=https%3A%2F%2Fvault.azure.net"));
    assert!(imds_req.contains("client_id=uami-1"));
    assert!(imds_req.to_ascii_lowercase().contains("metadata: true"));
    assert!(
        kv_req
            .to_ascii_lowercase()
            .contains("authorization: bearer imds-tok")
    );

    // 2. App Service IDENTITY_ENDPOINT
    let app_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let app_url = format!("http://{}/msi/token", app_listener.local_addr().unwrap());
    let kv_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let kv_addr = format!("http://{}", kv_listener.local_addr().unwrap());
    let kv_origin = kv_addr.clone();

    let app_worker = thread::spawn(move || {
        let (stream, _) = app_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        send_http(
            stream,
            200,
            r#"{"access_token":"app-tok","expires_in":3600}"#,
        );
        req
    });
    let kv_worker = thread::spawn(move || {
        let (stream, _) = kv_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        send_http(
            stream,
            200,
            &format!(r#"{{"id":"{kv_origin}/secrets/s/1","value":"ok2"}}"#),
        );
        req
    });
    let client = Client::new(
        AzureDriver::new(Config {
            vault: "v".into(),
            address: kv_addr,
            credential: AzureCredential::ManagedIdentity(ManagedIdentityConfig {
                resource_id: Some("/subscriptions/sub/resourceGroups/rg/providers/id".into()),
                identity_endpoint: Some(app_url),
                identity_header: Some(SecretValue::new(b"app-header-secret".to_vec())),
                ..ManagedIdentityConfig::default()
            }),
            allow_http_loopback: true,
        })
        .unwrap(),
    );
    assert_eq!(client.get("v", "s").unwrap().value.expose(), b"ok2");
    let app_req = app_worker.join().unwrap();
    let kv_req = kv_worker.join().unwrap();
    assert!(app_req.contains("api-version=2019-08-01"));
    assert!(app_req.contains("mi_res_id="));
    assert!(
        app_req
            .to_ascii_lowercase()
            .contains("x-identity-header: app-header-secret")
    );
    assert!(
        kv_req
            .to_ascii_lowercase()
            .contains("authorization: bearer app-tok")
    );

    // 3. WorkloadIdentity + Chain fallback
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("federated.jwt");
    std::fs::write(&token_path, "jwt-assertion-body\n").unwrap();

    let auth_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let authority = format!("http://{}", auth_listener.local_addr().unwrap());
    let kv_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let kv_addr = format!("http://{}", kv_listener.local_addr().unwrap());
    let kv_origin = kv_addr.clone();

    let auth_worker = thread::spawn(move || {
        let (stream, _) = auth_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        send_http(stream, 200, r#"{"access_token":"wi-tok","expires_in":600}"#);
        req
    });
    let kv_worker = thread::spawn(move || {
        let (stream, _) = kv_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        send_http(
            stream,
            200,
            &format!(r#"{{"id":"{kv_origin}/secrets/s/1","value":"ok3"}}"#),
        );
        req
    });
    let client = Client::new(
        AzureDriver::new(Config {
            vault: "v".into(),
            address: kv_addr,
            credential: AzureCredential::Chain(vec![
                AzureCredential::WorkloadIdentity {
                    tenant_id: "t1".into(),
                    client_id: "c1".into(),
                    token_file: dir.path().join("missing.jwt"),
                    authority: Some(authority.clone()),
                },
                AzureCredential::WorkloadIdentity {
                    tenant_id: "t1".into(),
                    client_id: "c1".into(),
                    token_file: token_path,
                    authority: Some(authority),
                },
            ]),
            allow_http_loopback: true,
        })
        .unwrap(),
    );
    assert_eq!(client.get("v", "s").unwrap().value.expose(), b"ok3");
    let auth_req = auth_worker.join().unwrap();
    let kv_req = kv_worker.join().unwrap();
    assert!(auth_req.contains("client_assertion=jwt-assertion-body"));
    assert!(
        kv_req
            .to_ascii_lowercase()
            .contains("authorization: bearer wi-tok")
    );
}

#[cfg(all(unix, feature = "azure-cli"))]
#[test]
fn azure_cli_fetches_token_with_neotales_exec() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("az");
    let args_log = dir.path().join("args.txt");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\nprintf '%s\\n' '{{\"accessToken\":\"cli-tok-123\",\"expires_on\":4102444800}}'\n",
            args_log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

    let kv_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let kv_addr = format!("http://{}", kv_listener.local_addr().unwrap());
    let kv_origin = kv_addr.clone();
    let kv_worker = thread::spawn(move || {
        let (stream, _) = kv_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        send_http(
            stream,
            200,
            &format!(r#"{{"id":"{kv_origin}/secrets/s/1","value":"cli-ok"}}"#),
        );
        req
    });

    let client = Client::new(
        AzureDriver::new(Config {
            vault: "v".into(),
            address: kv_addr,
            credential: AzureCredential::AzureCli {
                program: script,
                tenant_id: Some("t-cli".into()),
                subscription: Some("sub-cli".into()),
            },
            allow_http_loopback: true,
        })
        .unwrap(),
    );
    assert_eq!(client.get("v", "s").unwrap().value.expose(), b"cli-ok");
    let kv_req = kv_worker.join().unwrap();
    assert!(
        kv_req
            .to_ascii_lowercase()
            .contains("authorization: bearer cli-tok-123")
    );
    let logged = std::fs::read_to_string(&args_log).unwrap();
    assert!(
        logged
            .contains("account get-access-token --resource https://vault.azure.net --output json")
    );
    assert!(logged.contains("--tenant t-cli"));
    assert!(logged.contains("--subscription sub-cli"));
}
