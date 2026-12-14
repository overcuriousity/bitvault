# AGENTS.md

BitVault is a self-hosted pastebin, file drop and URL shortener whose pastes are addressed by three BIP39 words, for people who run their own small server.

## Rules

This app follows the overcuriousity dev manifest **v2026.11.3**:
https://github.com/overcuriousity/overcuriousity-dev-manifest/tree/v2026.11.3/manifest

- Language: rust. Kind: web. Profile: everyday.
- Read the manifest files in number order before changing UI, security or ops.
- Before declaring work done, run `manifest/99-review-checklist.md` and `oc-check .`.
- bitvault depends on no manifest code. Its security layer (`security.rs`, `ratelimit.rs`), config, asset serving and page shell are its own.
- The design files in `assets/vendor/oc/` are copied unmodified from the manifest; `assets/vendor/oc/SOURCE.md` names the tag and source path of each file. Updating means a deliberate re-copy from a newer tag.
- Secret pastes derive their key with PBKDF2 in the browser; Argon2 there would need `wasm-unsafe-eval`.

## Deviations

| Rule | Deviation | Why | Status |
|---|---|---|---|
| INT-01 | Delete is immediate and permanent, without undo or Trash. | A paste is a throwaway share; Trash would keep what the sender meant to destroy. Owner decision. | accepted |
| VIS-11 | Theme and text size live in `localStorage`, also for the admin. | The single in-memory admin session has nowhere durable to keep them. | accepted |
| SEC-10 | With `insecure_http` any Host is answered, so DNS rebinding can reach the instance. | LAN use as in 1.6.0, by the owner's decision; start-up logs a warning. Fix: check Host against `public_url` and `extra_hosts` in that mode too. | planned |
| VIS-02 | No contrast unit test. | Not written yet. | planned |
| STK table | No tower-sessions, OIDC, passkeys or MCP: one in-memory admin session, no user accounts. | Owner decision: bitvault has no users beyond the admin. | accepted |
| VIS type table | Larger type and controls than the kit tokens; one centred column with the top bar aligned to it. Overrides at the top of `assets/css/app.css`. | Owner decision. | accepted |
| VIS-08 | The home box's border carries a pointer-following spot drawn with a radial gradient from token colours; plain without a fine pointer. | Owner decision. | accepted |
| VIS-23 | The Live edit button pulses between two token colours while others edit; still under `prefers-reduced-motion`. | Owner decision; the state stays visible. | accepted |

## Layout

- `src/domain/` all paste rules, as plain functions over `&AppState`.
- `src/web/` Askama pages and `src/api/` the REST API (utoipa): thin adapters over the domain.
- `src/domain/live/` rooms, sessions and text operations for live edit.
- `src/web/live.rs` live edit's two event streams and its edit route.
- `src/security.rs`, `src/ratelimit.rs`, `src/config.rs`, `src/deployment.rs`, `src/assets.rs`: security layer, config, asset serving.
- `templates/` Askama templates; `assets/css`, `assets/js` bitvault's own; `assets/vendor/` copied files.
- `migrations/` SQLite schema; `.sqlx/` the committed offline query data.
- `tests/` integration tests on real SQLite in temp dirs; `tests/fixtures/` interop fixtures shared with the JS tests.
- `deploy/`, `install.sh`, `scripts/` ops; `config.example.toml` documents every key.

## Commands

- `cargo fmt --all --check`
- `cargo clippy --all-targets --all-features -- -D warnings`
- `cargo test --all-features` (the `test-hooks` feature, enabled by a self dev-dependency, adds the browser-format decoders the tests need)
- `node --test 'assets/js/*.test.mjs'`
- `cargo deny check`
- `cargo sqlx prepare -- --all-targets --all-features` after changing any `sqlx::query!`; commit `.sqlx/`.
- `BITVAULT_WRITE_FIXTURES=1 node --test 'assets/js/crypto.test.mjs'` regenerates the JS interop fixture; commit it only on purpose.
- `tests/fixtures/js/kotlin-alg2.json` comes from the Android app (bitvault-android: `BITVAULT_WRITE_FIXTURES=1 ./gradlew :app:testDebugUnitTest --tests '*writes_kotlin_fixture*'`); commit it only on purpose.
- `sh scripts/third-party.sh > THIRD-PARTY-LICENSES` after dependency changes (needs `cargo-about`).
- Release: bump `version` in `Cargo.toml` and add its `## [version]` section to `CHANGELOG.md`. When `ci` passes on master, `tag.yml` tags `v<version>` and runs `release.yml`. Pushing a tag by hand also releases.
