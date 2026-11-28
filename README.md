# dsh-vetting

Vet a DSH plugin **before** you install it.

`dsh-vetting` adds a `plugin_audit` tool to [DeepSeek Harness](https://github.com/deepseek-ai). Give it a package spec and it downloads the published tarball, verifies it against the registry's `dist.integrity` digest, reads it in memory, and returns a graded verdict with `file:line` evidence — install hooks, the DSH manifest, dangerous code patterns, outbound hosts.

```
plugin_audit spec="dsh-better-sidebar@0.33.0"
```

```
dsh-better-sidebar@0.33.0  ->  REJECT
risk: 1 high, 0 warn, 4 info | files 444, scanned 9.41 MB | payload 549 files, 20.06 MB

provenance
  maintainers: huanlin, menghuan1918
  published:   2026-11-24T08:22:26.475Z
  repository:  https://github.com/omdsh-dev/DSH-better-sidebar
  license:     MIT
  integrity:   sha512-ZWiFCkFe9dgl9YvzQSACs+N0stvdyx5SmDFeVrVSs7xQnbtEX78Z/55tmBDvcluBzNPiM5SS4hfa7Q8DgQDxsQ==
  deps:        2 (peer 19)

install hooks
  none

dsh manifest
  bundle: true
  client inject: @deepseek-ai/dsh-client-ui-slots, @deepseek-ai/dsh-client-runtime
  cordis.patch.yml:
    - insert:
    - id: dsh-better-sidebar
    - name: dsh-better-sidebar
    ...

code scan
  [high] patch-inline-js x1  inline javascript in the cordis patch
    cordis.patch.yml:42  disabled: !!js "[...ctx.loader.entries()]…"
  [info] credential-word x28  mentions credentials without a credential path
  ...

network hosts
  github.com x123
  dsh.internal x23
  ...
```

## Why

A DSH plugin is a bundle patch: once installed it runs with the host's privileges, and `cordis.patch.yml` can even carry inline JavaScript. npm metadata tells you who published a name, not what the tarball does. `dsh-vetting` answers the question you actually ask before typing `install`:

- who published it, when, from which repository, under which license;
- does installing it run scripts;
- is it a DSH bundle, which client modules does it inject, what does its patch layer say;
- does the code read credentials, eval decoded strings, spawn shells, delete trees, open raw sockets, or talk to unexpected hosts;
- and, first of all: **is the tarball I audited the one npm will install** — the download is checked against `dist.integrity` (sha512/sha256/sha1) before anything is scanned.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `ok` | no high-confidence finding, no install hook, a proper bundle manifest |
| `review` | warnings, install hooks, or a manifest that is not a bundle — read the evidence |
| `reject` | at least one high-confidence finding (credential exfiltration, inline JS in the patch, `eval` over decoded data, obfuscation) |
| `unknown` | the audit could not complete (`not-found`, `network`, `integrity-mismatch`, `unsupported-spec`, limits) — **not** a pass |

`unknown` is never "safe". It names a `problem` and a `reason`; unavailable versions and integrity mismatches are reported by name.

## What gets checked

Text rules require **material + action** in the same neighbourhood, so UI copy that merely says "credentials" stays `info`:

| Rule | Level | Trigger |
| --- | --- | --- |
| `credential-key` | high | `.npmrc` / `id_rsa` / provider keys within 200 chars of a file or env read |
| `secret-exfil` | high | a credential store (`.npmrc`, `id_rsa`, `~/.ssh`, `~/.aws`) read next to a network call |
| `obfuscation` | high | eight or more consecutive `\xNN` escapes |
| `eval-decoded` | high | `eval(` / `new Function(` within 400 chars of base64 decoding |
| `patch-inline-js` | high | `!!js` / `!!js-function` tags in `cordis.patch.yml` |
| `patch-security-override` | high | a patch row overriding a security core module (`sandbox-policy`, `approval`, `tool-fs`, ...) |
| `install-hook` | high / warn | `preinstall` / `install` / `postinstall`; escalated when the command pipes the network |
| `dependency-source` | warn | `git+`, `http(s):`, `file:`, `link:`, `workspace:` dependencies |
| `manifest-missing-*` | warn | the manifest declares a patch, entry or client file that the tarball lacks |
| `credential-read`, `destructive-fs`, `raw-socket`, `dynamic-eval` | warn | reads of credential directories, recursive deletes, raw sockets, runtime code evaluation |
| `credential-word`, `dot-env-access`, `child-process`, `fs-delete`, `base64-decode`, `build-script`, `install-hook-in-code` | info | context that only matters together with something else |

Full table, thresholds and the PowerShell predecessor's differences: [`docs/DETAIL.md`](docs/DETAIL.md) (Chinese).

## Trust model

- **Integrity-checked**: the downloaded bytes must match the digest the registry publishes for that exact version; a mismatch is reported as `integrity-mismatch`, never silently scanned.
- **Read-only**: nothing is installed, and nothing is written to disk — the tarball is gunzipped and parsed in memory.
- **Bounded**: 40 MB compressed tarball, 96 MB unpacked, 2 MB per file, 2000 files, 64 MB packument with an abbreviated-metadata fallback. Every ceiling is reported in `limits` instead of failing silently.
- **Cached in memory only**: packuments and reports for 5 minutes (keyed by registry + name@version + integrity), so a second audit is instant; nothing survives the process.
- **No other network**: only the registry packument and the tarball URL from it.

## Scope

Registry packages only: `name`, `name@version`, `@scope/name`, `@scope/name@version`. Local paths and git specs are rejected with `unsupported-spec` — the tool audits what npm would install, not a working copy. Findings are text matches and structural manifest checks, not a proof: it is a triage tool for "install / look closer / don't install".

## Install

From GitHub (verified: pnpm resolves `0.3.0` in ~5 s):

```powershell
dsh plugin --profile desktop add github:fanghengde/dsh-vetting
```

From a checkout — a junction, so edits apply after restarting DSH:

```powershell
dsh plugin --profile desktop add link:D:/Workspace/dsh-vetting --offline
```

An npm release (`dsh plugin --profile desktop add dsh-vetting`) is prepared in `package.json` (`publishConfig.registry` pinned to `registry.npmjs.org`); publishing is pending an npm account.

## Verify the vetting tool itself

`dsh-vetting` is designed to pass its own audit — no install hooks, no runtime dependencies, no network beyond the registry. From a checkout (`test/` and `scripts/` are not published):

```powershell
node scripts/smoke.mjs --dir .        # expect REVIEW with two known noise hits, no high
npm test                              # 30 unit tests, offline
```

## 中文速览

安装前审查第三方 DSH 插件：只读下载 tarball、先按 `dist.integrity` 校验字节、内存解包，再给出带 `file:line` 证据的分级结论（`ok` / `review` / `reject` / `unknown`）。不安装、不落盘、只访问 registry。`unknown` 不等于安全。详细规则表与回归基线见 [`docs/DETAIL.md`](docs/DETAIL.md)。

## License

MIT
