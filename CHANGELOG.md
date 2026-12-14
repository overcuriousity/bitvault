# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are CalVer `YYYY.M.N`.

## [2026.12.3]

### Changed

- CI uses actions/setup-node 7.2.0 and cargo-deny-action 2.1.5.

## [2026.12.2]

### Added

- `POST /api/v1/lookup` tells a client whether typed text is the address of a paste, read as the home box reads it; `/api/v1/config` says `lookup: true`.

## [2026.12.1]

### Added

- The API creates Secret pastes from containers sealed by the client (multipart only), for native clients; such a create carries no plaintext `content`, `syntax` or `password`.
- `GET /api/v1/config` lists the privacy levels, expiry choices, defaults and limits this server offers.

### Security

- serde_json 1.0.157 (RUSTSEC-2026-0649). pin-project-lite, serde and sha2 moved to releases that are not yanked.

## [2026.11.8]

### Changed

- Follows manifest v2026.11.3: `AGENTS.md` lists deviations by rule ID, and `oc-check` runs in CI.
- Design files re-copied from manifest v2026.11.3 (additions only).

### Security

- url 2.5.9 (RUSTSEC-2026-0592).

## [2026.11.7]

### Added

- Live edit: several people can type in one editable public, unlisted or private paste at the same time, up to 64 at once. The server merges what they type and saves it shortly after typing pauses. Open read views follow the text and show a pulsing Live edit button. Without JavaScript, and for pastes with burn after reads, the edit form with Save changes is still used.
- `live_edit` config key, on by default.
- Edits made through the form or the API, deletes and expiry reach a live edit that is running. If the server restarts, open pages reconnect by themselves, and anyone who typed in the meantime is told and keeps a copy of their text.
- Merging a version change to master now tags and publishes the release by itself.

### Changed

- `deploy/nginx.conf` passes the `/<words>/events` and `/<words>/live/events` streams through unbuffered, with keep-alive to the app. A proxy you configure yourself must do the same.
- Each address may keep 16 live streams open. Put your reverse proxy in `trusted_proxies` (by default, a proxy on the same host is trusted), or every visitor counts as the proxy's address.
- Live edit refuses edits that would cost too much, and its budgets count the paste's history.

## [2026.11.6]

### Fixed

- The Enigma's text box is full width again; 2026.11.5 had shrunk it to a narrow box.

## [2026.11.5]

### Fixed

- A text opened with "Decipher with Enigma" no longer lands in the Enigma's text box before the key is set. The rotor windows show where the rotors stand after the text, so setting the key over a filled box set the wrong start and the text did not decipher. The text now waits: set the key, then press Type, and the machine keys it in one letter every half second.

### Changed

- Dependency updates: base64 0.23, rust-embed 8.14, sd-notify 0.5, sqlx 0.9 and tower-http 0.7.

## [2026.11.4]

### Added

- The box on the home page offers "Decipher with Enigma" while it holds what looks like Enigma output, groups of five capital letters. The button opens the Enigma page with that text.
- The Enigma page's result has a copy button.

### Changed

- The Enigma page has the compact look it was designed with: narrow rotor columns in the middle of the panel, one small ring control per rotor, the letter a rotor stands at in bold between two fine lines, and plugboard letters over two round sockets each. Its rotor choices are styled on touch devices too, and cables no longer hang out of the plugboard.

## [2026.11.3]

### Fixed

- The Enigma keeps keyboard focus on plugboard letters, spaces touch controls correctly, and delays its create spinner.

## [2026.11.2]

### Added

- An Enigma page linked from the footer: a working three-rotor Enigma I with rotor, ring, start and plugboard settings. Its result can be kept as a paste; a cipher from the 1930s protects nothing.

## [2026.11.1]

### Changed

- The home page looks like a place to write again: the box is a tall text area that says text and links go in it, the options are open and the file field is in view. The box becomes one line, with the options folded, only once the words in it name a paste that exists.
- The box's border carries a faint light that follows the mouse pointer.
- A paste that is one web address no longer redirects. It opens its page, which shows the address with a copy button and a "Go to URL" button, so following it is your choice and nobody can hide a target behind your instance's address. `?view` is no longer needed and is ignored.

## [2026.11.0]

This is a rewrite and a fresh start. There is no compatibility with 1.6.0: no data migration, the URLs differ, the configuration is a new TOML file and the API is new. Start with an empty data directory.

### Changed

- Rewritten to the overcuriousity dev manifest v2026.11.0: axum, Askama, htmx, SQLite via sqlx, a strict content security policy and the manifest's design tokens.
- Configuration is a TOML file (`--config`) with `BITVAULT__SECTION__KEY` environment overrides and `*_FILE` variants for secrets. See `config.example.toml`.
- Releases ship offline bundles for x86_64 and aarch64 (musl) with `install.sh`, a systemd unit, an nginx template and checksums. Docker images are no longer published.
- Port and bind address are now one `bind` key (`BITVAULT_PORT`, `BITVAULT_BIND`); `public_url`, `short_url` and `data_dir` replace `BITVAULT_PUBLIC_PATH`, `BITVAULT_SHORT_PATH` and `BITVAULT_DATA_DIR`.
- `BITVAULT_NO_LISTING` became `listing`, `BITVAULT_HIGHLIGHTSYNTAX` became `highlight`, and `BITVAULT_ETERNAL_PASTA` became `never` in `expiry_choices` and `max_expiry`.
- `BITVAULT_ENABLE_READONLY`, `BITVAULT_ENCRYPTION_CLIENT_SIDE` and `BITVAULT_ENCRYPTION_SERVER_SIDE` became entries in `privacy_levels`; `BITVAULT_MAX_FILE_SIZE_UNENCRYPTED_MB` and `BITVAULT_MAX_FILE_SIZE_ENCRYPTED_MB` became `max_file_mb` and `max_secret_file_mb`.
- The admin password has no default; without one there is no admin page.
- BitVault must be served over https from one public host: a non-loopback `bind` needs an https `public_url`, and requests for any other host name are refused. `insecure_http = true` opts out for private networks (any host name, no HSTS, no Secret pastes); see the README.
- `editable` now means the "Allow editing" checkbox is shown and pre-checked on new pastes, and it sets the API default.
- Text is limited to 1 MiB per paste.
- Read-only pastes take no password: anyone with the address reads them, nobody changes or deletes them, and only the administrator can remove one.
- A private or secret paste asks for its password once. The opened page deletes it (and changes a private one) without asking again.
- The expiries 2, 4, 8 and 16 years exist again, but only as opt-in through `expiry_choices`.

### Added

- Secret file encryption: files in a Secret paste are encrypted in the browser.
- Three-word canonical URLs: every paste lives at `/{three-words}`.
- A secret paste's page shows its ciphertext and the salt, iteration count, IV, associated data and tag that decrypt it in another tool.
- The privacy menu groups the levels by encryption: not encrypted, encrypted on the server, end-to-end encrypted.
- A generated OpenAPI document at `/api/v1/openapi.json`, and an API reference at `/docs` rendered from it on the server, with a `curl` line for each call.
- Per-address rate limits: creates 30 per minute (burst 10), other API calls 120 (burst 30), wrong passwords (the uploader password included) 10 (burst 5), and lookups of words that match no paste 20 (burst 10), so unlisted pastes cannot be enumerated.
- After creating on the web you see the new paste with its words, address, Copy link, Share, QR code and delete; creating on the home page shows upload progress and you can paste images from the clipboard.
- One box on the home page: text or a link becomes a new paste, and three words (or a pasted link to a paste here) open the paste they name, with Enter. The words may be separated by spaces or hyphens, run together, or cut to their first four letters; Tab completes a word. The options fold away until the box holds text.
- Add `?view` to a link's address to see where it goes before following it.
- Syntax "Automatic" (the default) detects the language from the first line, such as a shebang; code gets line numbers.
- Copy text and Share (where the browser has it) on paste pages; raw text, link and QR stay in one toolbar.
- File downloads send `Content-Length` and resume with byte ranges, except in private pastes and zip downloads.
- `install.sh --sha256 <checksum>` refuses a bundle that does not match the release's `SHA256SUMS`.
- The admin table shows 50 pastes a page; its totals still cover every paste.
- Files other than raster images download as `application/octet-stream`, whatever their name.
- Guide and API in the navigation, help links on the create form, a version footer, and an admin settings summary.

### Removed

- `BITVAULT_BASIC_AUTH_USERNAME` and `BITVAULT_BASIC_AUTH_PASSWORD` (HTTP Basic Auth).
- `BITVAULT_ADMIN_USERNAME` (there is one admin, with a password only).
- `BITVAULT_API_KEY` (the API needs no key).
- `BITVAULT_PRIVATE` and `BITVAULT_READONLY` (private and read-only instance modes).
- `BITVAULT_JSON_DB` (SQLite only) and `BITVAULT_HASH_IDS` (three-word addresses only).
- `BITVAULT_CUSTOM_CSS`, `BITVAULT_PURE_HTML` and `BITVAULT_WIDE` (one design, one layout).
- `BITVAULT_HIDE_HEADER`, `BITVAULT_HIDE_FOOTER`, `BITVAULT_HIDE_LOGO` and `BITVAULT_FOOTER_TEXT`.
- `BITVAULT_THREADS` (the runtime sizes itself).
- `BITVAULT_GC_DAYS`. Expired pastes are purged within a minute, but it also deleted pastes that nobody had read for that many days; there is no replacement.
- `BITVAULT_ENABLE_BURN_AFTER` (burn after reading is always available; `default_burn_after` sets the default) and `BITVAULT_NO_FILE_UPLOAD`.
- The Docker image, `compose.yaml`, `.env` and `docker-setup.sh`.
