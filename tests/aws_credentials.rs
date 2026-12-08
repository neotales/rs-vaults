use neotales_vaults::aws::{
    AwsCredential, AwsDriver, Config, ContainerCredentialsConfig, ImdsConfig,
};
use neotales_vaults::{Client, EnsureSecret, ErrorKind, SecretValue};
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

fn send_http(mut stream: std::net::TcpStream, status: u16, content_type: &str, body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        _ => "Error",
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}

#[test]
fn rejects_invalid_config_and_credentials_before_network() {
    assert_eq!(
        AwsDriver::new(Config {
            vault: String::new(),
            region: "us-east-1".into(),
            endpoint: None,
            credential: AwsCredential::imds(),
            allow_http_loopback: false,
        })
        .err()
        .unwrap()
        .kind,
        ErrorKind::InvalidInput
    );

    assert_eq!(
        AwsDriver::new(Config {
            vault: "v".into(),
            region: "us/east".into(),
            endpoint: None,
            credential: AwsCredential::imds(),
            allow_http_loopback: false,
        })
        .err()
        .unwrap()
        .kind,
        ErrorKind::InvalidInput
    );

    assert_eq!(
        AwsDriver::new(Config {
            vault: "v".into(),
            region: "us-east-1".into(),
            endpoint: None,
            credential: AwsCredential::Chain(vec![]),
            allow_http_loopback: false,
        })
        .err()
        .unwrap()
        .kind,
        ErrorKind::InvalidInput
    );

    assert_eq!(
        AwsDriver::new(Config {
            vault: "v".into(),
            region: "us-east-1".into(),
            endpoint: Some("https://secretsmanager.us-east-1.amazonaws.com".into()),
            credential: AwsCredential::WebIdentity {
                role_arn: "arn:aws:iam::123:role/r".into(),
                role_session_name: "s".into(),
                token_file: "/tmp/token".into(),
                sts_endpoint: Some("http://127.0.0.1:8080".into()),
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
fn sigv4_operations_round_trip_with_session_token_and_pagination() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());

    let worker = thread::spawn(move || {
        let mut reqs = Vec::new();
        // 1. Initial get_secret check from ensure_value -> ResourceNotFoundException
        let (stream, _) = listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        reqs.push(req);
        send_http(
            stream,
            400,
            "application/x-amz-json-1.1",
            r#"{"__type":"ResourceNotFoundException","Message":"not found"}"#,
        );
        // 2. CreateSecret races -> ResourceExistsException
        let (stream, _) = listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        reqs.push(req);
        send_http(
            stream,
            400,
            "application/x-amz-json-1.1",
            r#"{"__type":"ResourceExistsException","Message":"already exists"}"#,
        );
        // 3. GetSecretValue fallback inside ensure_secret -> returns secret
        let (stream, _) = listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        reqs.push(req);
        send_http(
            stream,
            200,
            "application/x-amz-json-1.1",
            r#"{"VersionId":"v-existing","SecretString":"from-aws"}"#,
        );
        // 4. ListSecrets page 1
        let (stream, _) = listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        reqs.push(req);
        send_http(
            stream,
            200,
            "application/x-amz-json-1.1",
            r#"{"SecretList":[{"Name":"a"}],"NextToken":"page-2"}"#,
        );
        // 5. ListSecrets page 2
        let (stream, _) = listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        reqs.push(req);
        send_http(
            stream,
            200,
            "application/x-amz-json-1.1",
            r#"{"SecretList":[{"Name":"b"}]}"#,
        );
        reqs
    });

    let client = Client::new(
        AwsDriver::new(Config {
            vault: "aws".into(),
            region: "us-west-2".into(),
            endpoint: Some(endpoint),
            credential: AwsCredential::static_credentials(
                "ASIAEXAMPLE",
                SecretValue::new(b"secret-123".to_vec()),
                Some(SecretValue::new(b"sess-tok-abc".to_vec())),
            ),
            allow_http_loopback: true,
        })
        .unwrap(),
    );

    let ensured = client
        .ensure_value("aws", "my-secret", &SecretValue::new(b"ignored".to_vec()))
        .unwrap();
    assert_eq!(ensured.value.expose(), b"from-aws");
    assert_eq!(ensured.metadata.version.as_deref(), Some("v-existing"));
    assert_eq!(client.list_secrets("aws").unwrap(), vec!["a", "b"]);

    let reqs = worker.join().unwrap();
    let lower = reqs[1].to_ascii_lowercase();
    assert!(lower.contains("x-amz-target: secretsmanager.createsecret"));
    assert!(lower.contains("x-amz-security-token: sess-tok-abc"));
    assert!(lower.contains("x-amz-date: "));
    assert!(lower.contains("x-amz-content-sha256: "));
    assert!(reqs[1].contains("AWS4-HMAC-SHA256 Credential=ASIAEXAMPLE/"));
    assert!(reqs[1].contains("/us-west-2/secretsmanager/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target, Signature="));
    assert!(reqs[4].contains(r#""NextToken":"page-2""#));
}

#[test]
fn imds_v2_caches_credentials_and_refreshes_once_on_expired_token() {
    let imds_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let imds_endpoint = format!("http://{}", imds_listener.local_addr().unwrap());
    let sm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sm_endpoint = format!("http://{}", sm_listener.local_addr().unwrap());

    let imds_worker = thread::spawn(move || {
        // First IMDS acquisition (PUT token -> GET roles -> GET role creds)
        let (stream, _) = imds_listener.accept().unwrap();
        let (put1, stream) = read_http_request(stream);
        send_http(stream, 200, "text/plain", "imds-v2-tok-1");

        let (stream, _) = imds_listener.accept().unwrap();
        let (list1, stream) = read_http_request(stream);
        send_http(stream, 200, "text/plain", "my-role\n");

        let (stream, _) = imds_listener.accept().unwrap();
        let (cred1, stream) = read_http_request(stream);
        send_http(
            stream,
            200,
            "application/json",
            r#"{"Code":"Success","AccessKeyId":"ASIAFIRST","SecretAccessKey":"sec1","Token":"tok1","Expiration":"2099-01-01T00:00:00Z"}"#,
        );

        // Second IMDS acquisition triggered by ExpiredTokenException
        let (stream, _) = imds_listener.accept().unwrap();
        let (_, stream) = read_http_request(stream);
        send_http(stream, 200, "text/plain", "imds-v2-tok-2");

        let (stream, _) = imds_listener.accept().unwrap();
        let (_, stream) = read_http_request(stream);
        send_http(stream, 200, "text/plain", "my-role");

        let (stream, _) = imds_listener.accept().unwrap();
        let (_, stream) = read_http_request(stream);
        send_http(
            stream,
            200,
            "application/json",
            r#"{"Code":"Success","AccessKeyId":"ASIASECOND","SecretAccessKey":"sec2","Token":"tok2","Expiration":"2099-01-01T00:00:00Z"}"#,
        );
        (put1, list1, cred1)
    });

    let sm_worker = thread::spawn(move || {
        let mut reqs = Vec::new();
        // Call 1 succeeds with ASIAFIRST
        let (stream, _) = sm_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        reqs.push(req);
        send_http(
            stream,
            200,
            "application/x-amz-json-1.1",
            r#"{"VersionId":"v1","SecretString":"one"}"#,
        );
        // Call 2 reuses cached ASIAFIRST (no second IMDS call yet!)
        let (stream, _) = sm_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        reqs.push(req);
        send_http(
            stream,
            200,
            "application/x-amz-json-1.1",
            r#"{"VersionId":"v2","SecretString":"two"}"#,
        );
        // Call 3 fails with ExpiredTokenException -> refreshes to ASIASECOND -> succeeds
        let (stream, _) = sm_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        reqs.push(req);
        send_http(
            stream,
            400,
            "application/x-amz-json-1.1",
            r#"{"__type":"com.amazonaws.secretsmanager#ExpiredTokenException","message":"expired"}"#,
        );
        let (stream, _) = sm_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        reqs.push(req);
        send_http(
            stream,
            200,
            "application/x-amz-json-1.1",
            r#"{"VersionId":"v3","SecretString":"three"}"#,
        );
        reqs
    });

    let client = Client::new(
        AwsDriver::new(Config {
            vault: "aws".into(),
            region: "us-east-1".into(),
            endpoint: Some(sm_endpoint),
            credential: AwsCredential::Imds(ImdsConfig {
                endpoint: Some(imds_endpoint),
                role: None,
            }),
            allow_http_loopback: true,
        })
        .unwrap(),
    );

    assert_eq!(client.get("aws", "s1").unwrap().value.expose(), b"one");
    assert_eq!(client.get("aws", "s2").unwrap().value.expose(), b"two");
    assert_eq!(client.get("aws", "s3").unwrap().value.expose(), b"three");

    let (put1, list1, cred1) = imds_worker.join().unwrap();
    let reqs = sm_worker.join().unwrap();
    assert!(put1.starts_with("PUT /latest/api/token "));
    assert!(list1.contains("GET /latest/meta-data/iam/security-credentials/ "));
    assert!(cred1.contains("GET /latest/meta-data/iam/security-credentials/my-role "));
    assert!(
        cred1
            .to_ascii_lowercase()
            .contains("x-aws-ec2-metadata-token: imds-v2-tok-1")
    );

    assert!(reqs[0].contains("Credential=ASIAFIRST/"));
    assert!(reqs[1].contains("Credential=ASIAFIRST/"));
    assert!(reqs[2].contains("Credential=ASIAFIRST/"));
    assert!(reqs[3].contains("Credential=ASIASECOND/"));
    assert!(
        reqs[3]
            .to_ascii_lowercase()
            .contains("x-amz-security-token: tok2")
    );
}

#[test]
fn container_and_web_identity_and_chain_fallback_work() {
    // 1. Container credentials with token file
    let dir = tempfile::tempdir().unwrap();
    let container_auth = dir.path().join("pod_token");
    std::fs::write(&container_auth, "pod-auth-secret\n").unwrap();

    let ctr_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ctr_uri = format!(
        "http://{}/v1/credentials",
        ctr_listener.local_addr().unwrap()
    );
    let sm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sm_endpoint = format!("http://{}", sm_listener.local_addr().unwrap());

    let ctr_worker = thread::spawn(move || {
        let (stream, _) = ctr_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        send_http(
            stream,
            200,
            "application/json",
            r#"{"AccessKeyId":"ASIACTR","SecretAccessKey":"sec-ctr","Token":"tok-ctr","Expiration":"2099-01-01T00:00:00Z"}"#,
        );
        req
    });
    let sm_worker = thread::spawn(move || {
        let (stream, _) = sm_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        send_http(
            stream,
            200,
            "application/x-amz-json-1.1",
            r#"{"VersionId":"vc","SecretString":"ctr-ok"}"#,
        );
        req
    });

    let client = Client::new(
        AwsDriver::new(Config {
            vault: "aws".into(),
            region: "eu-west-1".into(),
            endpoint: Some(sm_endpoint),
            credential: AwsCredential::Container(ContainerCredentialsConfig {
                full_uri: ctr_uri,
                authorization_token: None,
                authorization_token_file: Some(container_auth),
            }),
            allow_http_loopback: true,
        })
        .unwrap(),
    );
    assert_eq!(client.get("aws", "s").unwrap().value.expose(), b"ctr-ok");
    let ctr_req = ctr_worker.join().unwrap();
    let sm_req = sm_worker.join().unwrap();
    assert!(
        ctr_req
            .to_ascii_lowercase()
            .contains("authorization: pod-auth-secret")
    );
    assert!(sm_req.contains("Credential=ASIACTR/"));

    // 2. WebIdentity + Chain fallback
    let web_token = dir.path().join("oidc.jwt");
    std::fs::write(&web_token, "oidc-jwt-token\n").unwrap();

    let sts_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sts_uri = format!("http://{}/", sts_listener.local_addr().unwrap());
    let sm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sm_endpoint = format!("http://{}", sm_listener.local_addr().unwrap());

    let sts_worker = thread::spawn(move || {
        let (stream, _) = sts_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        send_http(
            stream,
            200,
            "text/xml",
            "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIASTS</AccessKeyId><SecretAccessKey>sec-sts</SecretAccessKey><SessionToken>tok-sts</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>",
        );
        req
    });
    let sm_worker = thread::spawn(move || {
        let (stream, _) = sm_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        send_http(
            stream,
            200,
            "application/x-amz-json-1.1",
            r#"{"VersionId":"vs","SecretString":"sts-ok"}"#,
        );
        req
    });

    let client = Client::new(
        AwsDriver::new(Config {
            vault: "aws".into(),
            region: "us-east-1".into(),
            endpoint: Some(sm_endpoint),
            credential: AwsCredential::Chain(vec![
                AwsCredential::WebIdentity {
                    role_arn: "arn:aws:iam::123:role/a".into(),
                    role_session_name: "s".into(),
                    token_file: dir.path().join("missing.jwt"),
                    sts_endpoint: Some(sts_uri.clone()),
                },
                AwsCredential::WebIdentity {
                    role_arn: "arn:aws:iam::123:role/a".into(),
                    role_session_name: "sess".into(),
                    token_file: web_token,
                    sts_endpoint: Some(sts_uri),
                },
            ]),
            allow_http_loopback: true,
        })
        .unwrap(),
    );
    assert_eq!(client.get("aws", "s").unwrap().value.expose(), b"sts-ok");
    let sts_req = sts_worker.join().unwrap();
    let sm_req = sm_worker.join().unwrap();
    assert!(sts_req.contains("Action=AssumeRoleWithWebIdentity"));
    assert!(sts_req.contains("WebIdentityToken=oidc-jwt-token"));
    assert!(sm_req.contains("Credential=ASIASTS/"));
}

#[cfg(all(unix, feature = "aws-cli"))]
#[test]
fn aws_cli_exports_credentials_with_neotales_exec() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("aws");
    let args_log = dir.path().join("args.txt");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\nprintf '%s\\n' '{{\"Version\":1,\"AccessKeyId\":\"ASIACLI\",\"SecretAccessKey\":\"sec-cli\",\"SessionToken\":\"tok-cli\",\"Expiration\":\"2099-01-01T00:00:00Z\"}}'\n",
            args_log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

    let sm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sm_endpoint = format!("http://{}", sm_listener.local_addr().unwrap());
    let sm_worker = thread::spawn(move || {
        let (stream, _) = sm_listener.accept().unwrap();
        let (req, stream) = read_http_request(stream);
        send_http(
            stream,
            200,
            "application/x-amz-json-1.1",
            r#"{"VersionId":"vcli","SecretString":"cli-ok"}"#,
        );
        req
    });

    let client = Client::new(
        AwsDriver::new(Config {
            vault: "aws".into(),
            region: "us-east-1".into(),
            endpoint: Some(sm_endpoint),
            credential: AwsCredential::AwsCli {
                program: script,
                profile: Some("dev-profile".into()),
            },
            allow_http_loopback: true,
        })
        .unwrap(),
    );
    assert_eq!(client.get("aws", "s").unwrap().value.expose(), b"cli-ok");
    let sm_req = sm_worker.join().unwrap();
    assert!(sm_req.contains("Credential=ASIACLI/"));
    assert!(
        sm_req
            .to_ascii_lowercase()
            .contains("x-amz-security-token: tok-cli")
    );
    let logged = std::fs::read_to_string(&args_log).unwrap();
    assert!(logged.contains("configure export-credentials --format process --profile dev-profile"));
}
