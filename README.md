# dsh-vetting

Vet a DSH plugin **before** you install it.

`dsh-vetting` adds a `plugin_vetting` tool to [DeepSeek Harness](https://github.com/deepseek-ai). Give it a package spec and it downloads the published tarball, verifies it against the registry's `dist.integrity` digest, reads it in memory, and returns a graded verdict with `file:line` evidence — install hooks, the DSH manifest, dangerous code patterns, outbound hosts. It audits three sources with the same checks: registry packages, local directories (`file:`, `link:`, or a path — fingerprinted snapshot of the working copy), and GitHub repositories (`github:user/repo[#ref]` — resolved to one commit, fingerprinted archive). Every report ends with a copy-pasteable `install` identity, and `compare` shows what changed between two versions.

```
plugin_vetting spec="dsh-better-sidebar@0.33.0"
```

```
dsh-better-sidebar@0.33.0  ->  REJECT
risk: 1 high, 0 warn, 4 info | files 444, scanned 9.41 MB | payload 549 files, 20.06 MB

source: registry https://registry.npmjs.org
install
  spec:        dsh-better-sidebar@0.33.0
  registry:    https://registry.npmjs.org
  integrity:   sha512-ZWiFCkFe9dgl9YvzQSACs+N0stvdyx5SmDFeVrVSs7xQnbtEX78Z/55tmBDvcluBzNPiM5SS4hfa7Q8DgQDxsQ==

provenance
  maintainers: huanlin, menghuan1918
  published:   2026-11-24T08:22:26.475Z
  repository:  https://github.com/omdsh-dev/DSH-better-sidebar
  license:     MIT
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

A report is evidence, not a rubber stamp. `install.integrity` pins the exact bytes you audited, `limits` says where the evidence is weaker, and every finding carries a `file:line`. How to weigh each rule layer, when a `reject` deserves a second read, and how to roll back a trial install are written up in [`docs/DETAIL.md`](docs/DETAIL.md) ("判读与处置").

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

- **Integrity-checked (registry)**: the downloaded bytes must match the digest the registry publishes for that exact version; a mismatch is reported as `integrity-mismatch`, never silently scanned.
- **Fingerprinted (local)**: a directory audit reports `source.fingerprint`, a sha256 over every kept file's path, size and content hash. Compare two snapshots to know whether anything changed; a local source has no registry digest, so `limits` says so instead of pretending it is pinned.
- **Pinned to a commit (GitHub)**: a `github:` spec is resolved to a commit sha before download (branch names and tags move), and the fingerprint is the sha256 of that archive — so "what I reviewed" and "what I install from that sha" are the same bytes. `limits` still names it a non-registry source.
- **Read-only**: nothing is installed, and nothing is written to disk — the tarball is gunzipped and parsed in memory, and a directory is only read.
- **Bounded**: 40 MB compressed tarball, 96 MB unpacked, 2 MB per file, 2000 files, 64 MB packument with an abbreviated-metadata fallback. Every ceiling is reported in `limits` instead of failing silently.
- **Cached in memory only**: registry packuments and reports for 5 minutes (keyed by registry + name@version + integrity), so a second audit is instant; nothing survives the process. Local snapshots are never cached — they change on disk.
- **No other network**: only the registry packument and the tarball URL from it (plus the GitHub API and codeload for `github:` specs).

## Pinning and diffing

Every successful audit carries an `install` block: the exact identity to install and the digest that pins it, so a review ends in one command instead of a version range.

| Field | Meaning |
| --- | --- |
| `install.spec` | `name@version`, or empty when the source is not installable from a registry (local directory, GitHub) |
| `install.registry` | the registry the audit actually read |
| `install.integrity` | `dist.integrity` of that version, verified against the downloaded bytes |
| `install.fingerprint` | snapshot or archive fingerprint for local and GitHub sources |

`compare` takes a second spec, audits it with the same rules, and reports what moved between the two. Both sides may come from different sources, which is the point of `file:` and `github:` support:

```
plugin_vetting spec="dsh-better-sidebar@0.33.0" compare="dsh-better-sidebar@0.32.0"
plugin_vetting spec="file:./my-plugin" compare="github:me/my-plugin#v1.2.0"
```

```
compare  github:me/my-plugin@1.2.0  ->  directory:me/my-plugin@1.3.0
  verdict:  ok -> review
  files:    +1 -0 ~2
  added:    src/new-rule.js
  changed:  package.json, src/rules.js
```

The diff covers findings added and removed (by rule, with severity and count), hosts added and removed, hooks added and removed, files added / removed / changed — with the changed paths listed, ten per bucket — plus `patchChanged` and `integrityChanged`. Both sides are labelled with their source kind, so `github:` and `directory:` never look like the same kind of evidence.

Files are compared by content on both sides. Text is hashed as UTF-8 with CRLF folded to LF, so a Windows checkout and the published tarball compare equal and a one-line prose edit is visible even at unchanged size; anything else is hashed as raw bytes, so a binary that changes without changing size is still caught. Text is recognised from the bytes (UTF-8 decodable, no NUL, at most 2 MB) rather than from the extension, and files above that cap fall back to byte hashing without the CRLF fold. An upgrade that gains a high finding, a new host or a new install hook is exactly what should stop an install; the reverse (findings vanishing without a file change) points at scanner precision, not at the package.

## Local directories and GitHub

| Input | Treated as |
| --- | --- |
| `file:./my-plugin`, `link:../my-plugin` | that directory |
| `D:/code/my-plugin`, `/opt/my-plugin`, `./my-plugin`, `../my-plugin`, `~/my-plugin` | that directory |
| everything with a `/` that is not `@scope/name` | that directory |
| `github:user/repo`, `github:user/repo#ref` | that repository at one commit |

The snapshot keeps authored files and skips `node_modules`, `.git`, `.hg`, `.svn`, `.tmp`, `.cache` and symlinks; the skip count lands in `scan.filesSkipped`. Files over 2 MB are counted and hashed but not scanned (they are reported in `payload`). Install hooks, the DSH manifest, the patch layer, the code rules, evidence paths and hosts are the same checks the tarball path runs — so a working copy can be vetted before it is ever published, and a repository can be vetted before it is released.

## Scope

Three sources: published registry packages (`name`, `name@version`, `@scope/name`, `@scope/name@version`), local directories, and GitHub repositories (`github:user/repo[#ref]`, one commit per audit). Git URLs (`git+https:`, `ssh:`), remote tarball URLs and other hosts are rejected with `unsupported-spec`. Findings are text matches and structural manifest checks, not a proof: it is a triage tool for "install / look closer / don't install".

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
node scripts/smoke.mjs --dir .        # expect REVIEW with no high findings
npm test                              # 60 unit tests, offline
```

## 中文速览

安装前审查第三方 DSH 插件：三种来源用同一套检查——registry 包只读下载 tarball、先按 `dist.integrity` 校验字节；本地目录（`file:` / `link:` / 路径）就地取快照并给出可复算的 `source.fingerprint`；GitHub 仓库（`github:user/repo[#ref]`）先解析到具体 commit，再对下载归档算指纹。全部内存解包，给出带 `file:line` 证据的分级结论（`ok` / `review` / `reject` / `unknown`），并附一份可直接复制的 `install` 安装身份（`name@version` + integrity）；加 `compare` 参数还能对比两个版本的差异（findings/hosts/hooks/文件/patch）。不安装、不落盘；除 registry 与 GitHub API/codeload 外不访问其他网络。`unknown` 不等于安全。详细规则表与回归基线见 [`docs/DETAIL.md`](docs/DETAIL.md)。

## License

MIT
