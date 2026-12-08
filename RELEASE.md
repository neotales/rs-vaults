# Releasing

`rs-vaults` publishes one root crate, `neotales-vaults`, with opt-in provider
features (`default = []`). `release.yml` checks that the crate version matches
the `v*` tag, runs checks and `cargo publish --dry-run --locked`, and then
publishes `neotales-vaults` using crates.io trusted publishing. A manual
workflow dispatch runs checks and the dry run only.

## Publication inventory

| Path | Package | Initial version |
| --- | --- | --- |
| `.` (`Cargo.toml`) | `neotales-vaults` | `0.0.0-alpha.0` |

Integration tests under `tests/` and test-only dev-dependencies are not
published independently.

## First release

The first version of `neotales-vaults` is `0.0.0-alpha.0`. crates.io trusted
publishing cannot create a new crate, so bootstrap `neotales-vaults` manually
from a clean working tree using `~/work/rs/publish.sh .`.

After the crate exists on crates.io, configure its trusted publisher with:
- organization: `neotales`
- repository: `rs-vaults`
- workflow: `release.yml`
- environment: *(empty)*

Enable trusted-publishing-only mode after bootstrap. Do not create the initial
`v0.0.0-alpha.0` tag until the bootstrap upload has succeeded.

## Later releases

1. Bump `version` in `Cargo.toml`, update `Cargo.lock`, commit, and push to `dev`.
2. Run `cargo publish --dry-run --locked`.
3. Tag that commit with the matching `v<version>` tag and push the tag.

An already uploaded version cannot be republished on crates.io. The workflow
uses OIDC trusted publishing with no long-lived `CARGO_REGISTRY_TOKEN` secret
and no GitHub environment.
