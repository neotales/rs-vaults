# Testing

Run the portable checks for core and all enabled features with:

```sh
cargo fmt --all -- --check
cargo test --no-default-features --all-targets --locked
cargo test --all-features --all-targets --locked
cargo test --all-features --doc --locked
cargo clippy --no-default-features --all-targets --locked -- -D warnings
cargo clippy --all-targets --all-features --locked -- -D warnings
```

Check individual feature isolation (confirming only opted-in dependencies build):

```sh
cargo tree --no-default-features --features aws
cargo tree --no-default-features --features azure
cargo check --no-default-features --features keepass
```

The integration tests below are ignored by default. They use disposable data
and do not need cloud credentials. Container tests require Docker and use
images pinned by digest in their test source. The cloud emulator and Infisical
tests require cached images; the Bitwarden/Vaultwarden testcontainers tests may
pull missing images. Container ports are published to loopback only.

```sh
cargo test --features vault --test vault_openbao -- --ignored
cargo test --features infisical --test infisical_live -- --ignored
cargo test --features "aws,local-crypto,local-json" --test aws_floci -- --ignored
cargo test --features "azure,local-crypto,local-json" --test azure_floci -- --ignored
cargo test --features "gcp,local-crypto,local-json" --test gcp_floci -- --ignored
cargo test --features vaultwarden --test vaultwarden_container -- --ignored
```

The Bitwarden and Vaultwarden container test requires a pinned Bitwarden CLI
binary via `NEOTALES_TEST_BW`, `openssl`, `python3`, and Docker. See
[`docs/providers/remote.md`](docs/providers/remote.md) and
[`tests/vaultwarden_container.rs`](tests/vaultwarden_container.rs).

On Linux, the following tests use a private D-Bus session, temporary home, and
temporary Secret Service. They require `dbus-run-session`, `dbus-send`, and
`gnome-keyring-daemon`; they do not touch the user keyring.

```sh
cargo test --features os --test os_linux_secret_service isolated_secret_service_round_trip -- --ignored --exact
cargo test --features keepass --test keepass_discovery isolated_credential_discovery -- --ignored --exact
```

Floci provides emulator coverage, not proof of interoperability with live
cloud accounts. The Bitwarden and Vaultwarden tests use disposable self-hosted
servers, not the Bitwarden cloud service. macOS Keychain and Windows Credential Manager
have not been exercised by the isolated Linux tests.
