# Changelog

All notable changes to `tvek-vscode` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.4] - 2026-12-27

### Changed
- Updated the VS Code Marketplace extension display name to `tvek (JSON)`.

## [0.1.3] - 2026-12-27

### Changed
- Renamed the VS Code Marketplace extension identifier from `xpt0xzv.tvek-vscode` to `xpt0xzv.tvek` (`package.json` `name: "tvek"`).

## [0.1.2] - 2026-12-26

### Added
- Extension icon (`images/icon.svg`, `images/icon.png`) and Marketplace `galleryBanner` metadata; allowlisted `extension/images/icon.png` in `scripts/verify-vsix.mjs` and `.vscodeignore`.
- Latest-stable-release resolution mode in `scripts/pin-tvek.mjs` when `--version` is omitted, validating `api.github.com` responses with redirect refusal, a 1 MiB body limit, a 30 s timeout, strict boolean `draft`/`prerelease` checks, stable tag regex, required asset preflight, and downgrade protection while keeping downloads on the fixed `github.com` release base URL.
- Strict allowlist ZIP/VSIX verifier (`scripts/verify-vsix.mjs`) enforcing mandatory non-empty `extension/LICENSE*`, target-specific binary checks, directory masquerading and polyglot LFH/CD mismatch rejection, and zero-byte inflate budget protection.
- Pin generation script (`scripts/pin-tvek.mjs`) with optional `gh attestation verify` provenance checking and fail-closed `THIRD-PARTY-NOTICES.txt` handling (`tvekNoticesSha256` and `--require-notices`).
- Root dual-license `LICENSE` file for Marketplace packaging compliance (dropped `--skip-license`).
- Archive-bundled `THIRD-PARTY-NOTICES.txt` extraction and verification in `scripts/fetch-binary.mjs` and `scripts/pin-tvek.mjs`, enforcing size caps, duplicate/symlink/traversal guards, cross-target digest consistency across all 7 release archives, and standalone release-asset fallback only when absent from all archives.
- Unit and E2E tests covering supply-chain pin validation, VSIX verification, LSP edit scoping, lifecycle coalescing, and command sanitization.

### Changed
- Updated pinned upstream `tvek` release from `0.1.4` to `0.1.7` with archive-bundled `THIRD-PARTY-NOTICES.txt` SHA-256 verification (keeping release `--require-notices` enforcement strict).
- Upgraded `vscode-languageclient` to `^12.0.0`, `cross-spawn` to `7.1.2`, `eslint` to `^10.17.0`, `typescript-eslint` to `8.77.0` (resolved), `@vscode/test-cli` to `^0.0.16`, `@vscode/test-electron` to `^4.0.0`, `@types/node` to `^24.19.5`, `ovsx` to `^1.5.0`, `actions/setup-node` to `7.2.0`, and `github/codeql-action` to `4.39.7`.
- Pinned `@types/vscode` to `~1.91.0` to match `engines.vscode` `^1.91.0` and converted `package.json` overrides to caret ranges with `minimatch` floored at `^11.0.10`.
- Cleaned `out-test` before compiling tests in `compile-tests` and removed `cache: 'npm'` from release automation.
- Updated `README.md` to use `https://` license links, document the `tvek.trace.server` `verbose` secret-redaction warning, and include `--no-dependencies` in the packaging command.

### Fixed
- Skipped no-op LSP restarts via `shouldReconcile` when effective config, workspace trust, and file workspace roots are unchanged, and snapshotted `workspaceRoots` for `resolveBinary()`.
- Made `activate()` non-blocking on initial binary probe/LSP start while awaiting `initialStart` in `waitForIdle()`.
- Added brief status bar feedback when `tvek.fixAll` has no applicable edits (`noEditor`, `unsupportedDocument`, `serverNotRunning`, `noFixes`).
- Eliminated the stale `'0.1.3'` fallback in `scripts/fetch-binary.mjs` `resolveVersion()`, failing closed when `package.json` has no `tvekVersion`.

### Security
- Pinned all 7 target archive SHA-256 digests (`tvekSha256`) in `package.json`, with fail-closed pre-network validation, constant-time digest comparison, `SHA256SUMS` drift rejection, `Object.hasOwn` target lookup, and strict Unix ZIP mode allowlisting in `scripts/fetch-binary.mjs`.
- Scoped `fixAll`, `provideCodeActions`, and `resolveCodeAction` workspace edits to the tracked document URI, dropping resource operations and stripping server-supplied commands.
- Remediated `minimatch` advisory `GHSA-3924-r96c-gp9w` via the `^11.0.10` override floor.
- Hardened release publishing to validate tags before checkout (`validate-tag`), gate publishing behind `environment: release`, verify existing draft release assets with upload-missing-only (no `--clobber`), and fail closed when publishing credentials are missing.
- Applied CLI error-sink sanitization across `fetch-binary`, `pin-tvek`, and `verify-vsix` to prevent log injection.
- Added verbose LSP tracing secret-redaction warnings to `package.json`, `SECURITY.md`, and `README.md`.

## [0.1.1] - 2026-11-28

### Added
- Standalone `tvek-vscode` extension implementation with offline stdio LSP mock, unit suites, and `@vscode/test-cli` E2E tests.
- SHA-pinned CI and 7-target VSIX release automation, CodeQL v4 scanning, SLSA provenance support, and repository governance documentation (`CONTRIBUTING.md`, `SECURITY.md`).

### Changed
- Upgraded `vscode-languageclient` to `^11.0.1`, `@vscode/vsce` to `^4.1.1`, `esbuild` to `^0.28.2`, `eslint` to `^10.15.0`, `mocha` to `^12.0.3`, `ovsx` to `^1.4.0`, and `typescript-eslint` to `^8.50.0`, pinning Node 24 LTS.
- Raised `engines.vscode` from `^1.90.0` to `^1.91.0` and hardened `.github/dependabot.yml`.

### Fixed
- Omitted `TransportKind.stdio` from `Executable` `serverOptions` to prevent unsupported `--stdio` flag injection into `tvek server`, and suppressed auto-restart when initial startup fails.
- Resolved `Contents/MacOS/Code` on macOS for VS Code 1.148+ E2E test execution.

### Security
- Remediated `minimatch` CVE-2026-118764 and hardened `scripts/fetch-binary.mjs` against TOCTOU races, log injection, and URL substring checks.

## [0.1.0] - 2026-11-26

### Added
- Initial release of `tvek-vscode` targeting `tvek` `v0.1.4` (`tvek server` over stdio LSP 3.17).
- Real-time RFC 8259 JSON and JSONC diagnostics, whole-document formatting, quick-fix code actions, and `source.fixAll.tvek` code actions on save.
- Workspace Trust security model restricting `tvek.path`, `tvek.importStrategy`, `.venv`, and workspace `PATH` resolution in untrusted workspaces.
- Serialized `LanguageClient` lifecycle manager with automatic server reload on `tvek.*` setting changes and Workspace Trust grants.
- Status bar `LanguageStatusItem` displaying resolved `tvek` version and executable source (`bundled`, `venv`, `path`, or `custom`).
- Zero-dependency release fetcher (`scripts/fetch-binary.mjs`) supporting all 7 VS Code platform targets with pre-extraction `SHA256SUMS` verification.

[0.1.4]: https://github.com/Xpt0xZv/tvek-vscode/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/Xpt0xZv/tvek-vscode/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Xpt0xZv/tvek-vscode/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Xpt0xZv/tvek-vscode/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Xpt0xZv/tvek-vscode/releases/tag/v0.1.0
