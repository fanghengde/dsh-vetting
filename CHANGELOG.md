# Changelog

All notable changes to this project. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Docs

- New `docs/DETAIL.md` section "判读与处置": how to read the three layers of findings, what to do for each verdict, how to discount a report that carries `limits`, and how to trial-install with a clean rollback. It also records that the tool does not store "already reviewed" decisions — verify with `compare` (`findingsAdded` empty) instead of memory.
- README's verdict section now says a report is evidence rather than a stamp, and points at that section.
- `docs/HANDOFF.md`: the pending `plugin-vetting` skill is marked superseded — evidence gathering, the rule table and the output format are code now (`plugin_vetting`), so a skill that restates them would only drift from this repository.

## [0.8.0] - 2026-11-28

### Changed

- **The tool is now `plugin_vetting`** (it was `plugin_audit`). The bundle and its install identity were renamed to `dsh-vetting` in 0.3.0, but the tool name had stayed behind; tool names and package names are independent namespaces, so this is the matching rename. Update any saved prompts or notes that call `plugin_audit` — nothing else changes: same parameters (`spec`, `compare`, `registry`), same report shape, same rules.

## [0.7.0] - 2026-11-28

### Added

- **Changed file paths**: `filesAdded` / `filesRemoved` / `filesChanged` became `{ count, paths }` buckets, listing up to ten paths per bucket (the count stays exact) and rendering as `added:` / `removed:` / `changed:` lines.
- `src/files.js` (`extensionOf`, `isCodeFile`, `isTextual`, `textToken`, `fileToken`) and `test/files.test.mjs`.

### Fixed

- **A directory compared with an archive reported unchanged files as modified.** The archive side built its file index from the entries it kept for scanning, so `LICENSE`, `.gitignore`, `icon.svg`, `docs/HANDOFF.md` and every other file outside the code extension list were recorded as `size:N` while the directory side recorded a content hash. Both sides now hash the bytes they send to the index (`fillArchiveIndex` in `src/audit.js`, `fileToken` in `src/files.js`).
- **A same-size edit outside the code extensions was invisible.** Files were classified as text by extension, so a one-character change in a `.md` file (or any other unscanned text) compared equal. Comparison now classifies text by content (UTF-8 decodable, no NUL, ≤ 2 MB), and the diff file lists make the change visible.
- **Binary files are compared by content too**: the archive side has the bytes anyway, so a same-size binary edit no longer hides — and a directory-vs-directory comparison regained the sensitivity it had before 0.7.0.

### Changed

- Text tokens fold CRLF to LF before hashing, so a Windows checkout and the published tarball of the same file compare equal.
- `tar.js`'s `onEntry` callback now receives the entry bytes (`(path, size, data)`); the local source records a token per file from the same function.
- The diff index keeps at most 2000 entries per side, the first 2000 in path order, so both sides keep the same subset whenever the tree fits the cap. Above the cap the comparison can over-report additions and removals; the archive side now says so with a `diff-index-capped` limit note (the local side already reported `local-truncated`).

### Tests

- 60 unit tests, still offline: file classification and token cases (CRLF folding, 2 MB boundary, binary content hash), a directory-vs-archive fixture using the production token function (proving the false positives are gone and a same-size prose edit is reported), and a rendered-diff case covering the ` (+N more)` truncation.

## [0.6.0] - 2026-11-28

### Added

- **`install` block**: every successful report carries `install = { spec, registry, package, version, integrity, fingerprint }` — a copy-pasteable `name@version` plus the digest that pins it. `spec` is empty for local and GitHub sources (not installable from a registry), where `fingerprint` is the thing to match instead. The rendered report gained an `install` section, and `provenance` no longer repeats the integrity line.
- **`compare` parameter**: `plugin_audit spec="pkg@new" compare="pkg@old"` audits both specs with the same rules and fills `diff` — `findingsAdded` / `findingsRemoved` (rule, severity, count), `hostsAdded` / `hostsRemoved`, `hooksAdded` / `hooksRemoved`, `filesAdded` / `filesRemoved` / `filesChanged`, `patchChanged`, `integrityChanged`. Scanned text files are compared by content sha256, everything else by size.
- `src/diff.js` (`buildDiff`, `emptyDiff`, `diffIsEmpty`) and `test/diff.test.mjs`; `scripts/smoke.mjs` gained `--compare`.

### Changed

- Audits can keep a per-file index (`path -> sha256:…` for scanned files, `size:…` otherwise) without exposing it in the report; the index is collected only when a comparison asks for it, so plain audits keep the report cache.
- Registry report caching is skipped when an index is requested (a cached report has no file index), while the packument cache still applies.
- `auditSpec` is now a thin wrapper over `auditSource`; `auditWithCompare` is the entry point that can run a second audit.

### Tests

- 47 unit tests, still offline: diff unit cases (added/removed rules and hosts, hook transitions, file add/remove/change counts, patch and integrity flags) plus an end-to-end comparison of two temporary directories.

## [0.5.0] - 2026-11-28

### Added

- **GitHub sources**: `github:user/repo` and `github:user/repo#ref` are now audited. The ref is resolved to a commit sha first (`HEAD` when omitted), the codeload archive for that sha is downloaded, and every existing check runs on it exactly as on a registry tarball. `source.kind` becomes `github` and `source.path` is `owner/repo#<sha>`.
- **Commit-pinned fingerprints**: a GitHub audit reports `source.fingerprint` as the sha256 of the downloaded archive, so a branch name never hides which bytes were reviewed. `limits` marks it a non-registry source (`non-registry-source: github commit <sha>`).
- `src/github.js` (`parseGitHubSpec`, `commitApiUrl`, `codeloadUrl`, `resolveCommit`, `fetchGitHubTarball`) and `test/github.test.mjs` (spec parsing, API/codeload URL construction); `tar.js` gained a `strip` option for the `<repo>-<sha>/` archive prefix.

### Changed

- `classifySpec` returns a GitHub plan instead of refusing it; `git+https:`, `ssh:` and remote tarball URLs are still `unsupported-spec`.
- `not-found` reasons no longer claim every missing thing was "not found on the registry" (`repository owner/repo was not found (HTTP 404)`).
- `auditSpec` dispatches three ways (registry / directory / GitHub); all three share `inspectArchive` + `applyPackageChecks`, so a rule cannot apply to only one source.
- GitHub audits are not cached: a repository moves, and a cached verdict could describe a different branch.

## [0.4.0] - 2026-11-28

### Added

- **Local directory sources**: `file:./dir`, `link:../dir`, absolute paths and `./`/`../`/`~` paths are now audited in place, with the same install-hook, DSH-manifest, patch-layer, code-rule and host checks as a registry tarball. `source = { kind, path, fingerprint, files, bytes }` is a new top-level report field (`kind` is `registry`, `directory` or empty when the audit failed).
- **Snapshot fingerprints**: a directory audit hashes every kept file (`path`, `size`, content sha256) into `source.fingerprint`, so two snapshots can be compared even though a working copy has no registry digest. `limits` names the gap explicitly (`integrity-unverified: local directory has no registry digest`).
- `src/source.js` (`classifySpec`, `readDirectorySource`, `fingerprintOf`, `LOCAL_LIMITS`, `SKIP_DIRECTORIES`) and `test/source.test.mjs` (9 cases: classification, skip rules, fingerprint stability and sensitivity, per-file cap, symlink skip, provenance/evidence for a directory audit, missing manifest, missing path).

### Changed

- `auditSpec` classifies the spec first and dispatches to the registry or directory pipeline; both share one `applyPackageChecks` so a new rule cannot apply to only one source.
- Local snapshots skip `node_modules`, `.git`, `.hg`, `.svn`, `.tmp`, `.cache` and symlinks; files above 2 MB are counted and hashed but not scanned. Ceilings: 2000 files / 96 MB, reported in `limits`.
- Local audits are never cached (a working copy changes on disk); `scripts/smoke.mjs --dir` and `--json` now go through `auditSpec`, so the smoke harness exercises the shipped code path.
- Rejected sources (`git+`, `github:`, remote tarball URLs) now say what to do instead: clone it and audit the directory.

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
