# Changelog

All notable changes to this project. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-11-28

First public release under the name `dsh-vetting` (MIT).

### Added

- **Integrity verification**: the downloaded tarball is checked against the registry's `dist.integrity` (sha512 / sha256 / sha1) before it is unpacked; a mismatch is reported as `problem: integrity-mismatch` instead of being scanned. The verified digest is exposed as `provenance.integrity`, and unrecognised digest formats are surfaced in `limits` rather than silently accepted.
- **In-memory caches**: packuments (8 entries) and reports (20 entries), TTL 5 minutes, keyed by registry + `name@version` + integrity. Cache hits set `scan.cached` and render as `(cached)`. Failures are never cached; `clearCache()` resets both.
- **Test suite**: 30 `node:test` cases that run offline — a hand-written ustar writer builds tarballs in memory, covering tar parsing, every rule's positive and negative case, verdict mapping, rendering and output-schema conformance (`npm test`).
- **Output schema guard**: the tool output schema is exported as `REPORT_SCHEMA` and validated against real reports in tests, so field drift fails before a host call does.
- `README.md`, `LICENSE`, `CHANGELOG.md`, `engines.node >= 22`, `repository`/`homepage`/`bugs` metadata and `publishConfig`.

### Changed

- Renamed from the local working name `dsh-plugin-audit` to `dsh-vetting` (the former name is taken on npm).
- `walkTar` now reports the kept-file ceiling: hitting `maxEntries` sets `truncated` with `archive exceeds the kept-file limit` instead of dropping files silently.
- Test fixtures are assembled at runtime (`test/samples.mjs`), so the repository does not trip its own scanner.

### Fixed

- The DOTENV rule no longer matches property access such as `process.env` or `v.env.X` (only dotenv file names).

## [0.2.0] - 2026-11-27

### Added

- `build-script` (info) for `prepare` / `prepack` / `prepublish` / `prepublishOnly` / `postpack`: packaging-time scripts are no longer treated as install hooks.
- `fs-delete` (info) and a narrowed `destructive-fs` (warn): only deletes that pass `recursive` / `force` / `rm -rf` escalate; `package.json` is exempt.
- `dependency-source` (warn) for `git+`, `git:`, `github:`, `http(s):`, `file:`, `link:`, `portal:` and `workspace:` dependency specs.
- `patch-inline-js` (high), `patch-security-override` (high), `manifest-missing-patch` / `-entry` / `-client` (warn).
- `credential-key` (high), `credential-read` (warn) and `credential-word` (info) replace the former single `secrets-access` rule.
- `eval-decoded` (high) and `base64-decode` (info) replace the coarse `obfuscation` heuristic; `obfuscation` now requires eight or more `\xNN` escapes.
- Packument ceiling raised to 64 MB, with an automatic corgi (`application/vnd.npm.install-v1+json`) fallback reported in `limits`.

### Changed

- `EXPECTED_HOSTS` accepts `dsh.internal`, `www.w3.org`, `localhost` and `127.0.0.1`.
- `secret-exfil` only escalates on credential stores, not on a plugin's own API key.

## [0.1.0] - 2026-11-27

### Added

- Initial port of `scripts/dsh-plugin-audit.ps1` into a DSH host bundle: the `plugin_audit` tool, registry spec parsing, in-memory tarball download, gunzip and ustar parsing, install-hook detection, DSH manifest inspection, text rules with `file:line` evidence, outbound host extraction, graded verdicts and a compact text renderer.
