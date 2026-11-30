# dsh-vetting

安装第三方 DSH 插件前的只读审查工具。`plugin_vetting` 对 registry 包只读取 npm 元数据与 tarball（不落盘、不安装、不改 profile）；对本地目录只读取文件、就地生成快照指纹；对 GitHub 仓库先解析到具体 commit、再下载该 commit 的归档并算指纹。

> 命名：bundle 名、npm 包名与安装身份都是 `dsh-vetting`；**工具名是 `plugin_vetting`**（0.8.0 起，之前叫 `plugin_audit`）。两者是不同命名空间，改包名不会连带改工具名。

## 它回答什么问题

| 问题 | 报告字段 |
| --- | --- |
| 这个包是谁发的、什么时候发的、仓库在哪、什么许可证 | `provenance` |
| 安装时会不会执行脚本 | `hooks` |
| 它是不是 DSH bundle、注入哪些 client 模块、patch 了什么 | `manifest` |
| 代码里有没有危险模式（读凭据 / 动态求值 / 子进程 / 删文件 / 裸 socket / 混淆） | `findings`（带 `file:line` 证据） |
| 会连哪些外部域名，是否超出预期清单 | `hosts`（`unexpected` 标记） |
| 综合结论 | `verdict`：`ok` / `review` / `reject` / `unknown` |

`verdict` 是分级判断而不是二值门禁：`high` → `reject`；出现 `warn`、存在安装钩子、或 `dsh` 清单声明了非 bundle → `review`；审计失败（包不存在、网络错误、非法 spec）→ `unknown`，并给出 `problem` 与 `reason`。

## 用法

宿主内（已安装并启用本 bundle）：

```
plugin_vetting spec="@vlln/dsh-autofork"
plugin_vetting spec="dsh-better-sidebar@0.33.0"
plugin_vetting spec="file:./my-plugin"          # 本地目录快照
plugin_vetting spec="link:D:/Workspace/my-plugin"
plugin_vetting spec="github:fanghengde/dsh-vetting"        # 解析到 commit 后审
plugin_vetting spec="github:fanghengde/dsh-vetting#v0.4.0" # 指定 ref
plugin_vetting spec="dsh-better-sidebar@0.33.0" compare="dsh-better-sidebar@0.32.0"  # 版本差异
```

命令行（开发期）：

```powershell
node scripts/smoke.mjs dsh-better-sidebar@0.33.0        # 人读文本
node scripts/smoke.mjs @vlln/dsh-autofork --json        # 原始 JSON
node scripts/smoke.mjs --dir .                          # 自扫本地目录（不联网）
node scripts/smoke.mjs dsh-better-sidebar@0.33.0 --compare dsh-better-sidebar@0.32.0
```

## 工作流层（0.6.0 / 0.7.0）

审计的结论要能直接落到动作上，所以报告带两块新内容：

- **`install` 块**：可复制的安装身份，而不是一段散文。
  ```
  install
    spec:        dsh-better-sidebar@0.33.0
    registry:    https://registry.npmjs.org
    integrity:   sha512-ZWiFCkFe…
  ```
  `install.spec` 在本地目录/GitHub 源下为空（本来就不从 registry 装），此时用 `install.fingerprint` 与 `source.fingerprint` 对齐；`install.registry` 是**实际读取的 registry**，而不是默认值。
- **`compare` 参数**：传第二个 spec，用同一套规则审一遍，再给出差异块。两侧可以来自不同来源，这正是本地/GitHub 源的价值：
  ```
  compare  github:me/my-plugin@1.2.0  ->  directory:me/my-plugin@1.3.0
    verdict:  ok -> review
    files:    +1 -0 ~2
    added:    src/new-rule.js
    changed:  package.json, src/rules.js
  ```
  差异覆盖：按规则聚合的 `findingsAdded` / `findingsRemoved`（带 severity 与 count）、`hostsAdded` / `hostsRemoved`、`hooksAdded` / `hooksRemoved`、`filesAdded` / `filesRemoved` / `filesChanged`、`patchChanged`、`integrityChanged`；每类最多列 10 条，按严重度排序；文件的三个桶各带 `count` 与 `paths`（10 条路径 + 超出部分只进计数）。
  两侧的标签带来源类型（`registry:` / `directory:` / `github:`），避免把两种证据混为一谈。
  文件级差异的口径（0.7.0 修）：**两侧都按内容比**。文本的判定是内容（UTF-8 可解码、无 NUL、≤2MB），不是扩展名；文本在哈希前把 CRLF 折成 LF，因此 Windows 检出的工作副本与发布归档里同一份文本相等，同尺寸的正文改动也能被抓到；非文本按原始字节的 sha256 比，所以同尺寸的二进制改动同样可见（归档侧本来就已经把每个 entry 的字节交给了索引）。超过 2MB 的文件走原始字节路径、无折行，这是唯一的口径差异。索引每侧最多记 2000 个文件，按路径序取前 2000——两侧口径一致，所以只要目录本身不超过上限，比较的就是同一批文件。超过上限时（归档侧或本地侧触顶）会出现 `diff-index-capped: 2000 of N files` 或 `local-truncated: …` 的 `limits` 提示，此时多出来的文件两侧各自只看到一部分，diff 可能多报增删，结论按上限内的子集看。
  两侧都审计成功才产生 `diff`；任一侧失败则 `limits` 写 `compare-skipped: <spec> audit did not complete`，`diff` 保持空块（固定形状不破）。带 `compare` 的审计不读写报告缓存（要建两份文件索引），packument 缓存仍生效。

## 信任层：钉住你审的那一份

报告里的 `provenance.version` 是**解析后确实被审计的版本**，`provenance.integrity` 是 registry 为该版本公布的摘要（`sha512-…`）。下载 tarball 之后先用同一摘要校验字节，再解包扫描：

- 摘要一致 → 报告里的结论对应的是 npm 实际会装的那份字节；
- 摘要不符 → `problem: "integrity-mismatch"`、`verdict: "unknown"`，报告写明期望值与实际值（不抛异常）；
- 摘要格式无法识别（不是 sha512/sha256/sha1）→ 不静默放行，`limits` 里写 `integrity-unverified`。

所以“审的和装的是不是同一个东西”不再依赖时间窗：拿 `name@version` + `integrity` 就能对上。

## 本地源（0.4.0）

工作副本没有 registry 摘要，但仍然值得在发布前审一遍。`file:` / `link:` 前缀、绝对路径、`./` `../` `~` 开头的路径，以及任何带路径分隔符且不是 `@scope/name` 的 spec，都按本地目录处理：

```
source: directory D:\Workspace\dsh-vetting
  fingerprint: sha256:808328ae…
```

- **快照口径**：递归读取，跳过 `node_modules`、`.git`、`.hg`、`.svn`、`.tmp`、`.cache` 与符号链接（跳过数记入 `scan.filesSkipped`，符号链接另在 `limits` 里注明条数）。
- **指纹**：`source.fingerprint` 是对 `path\t大小\t内容 sha256` 排序后的整体 sha256（带 `dsh-vetting/snapshot/1` 前缀），两次快照可直接比对；内容变了指纹就变，文件时间戳不参与。
- **与 registry 源共用同一套检查**：install hooks、`dsh` 清单、patch 层、代码规则、hosts 全部复用 `applyPackageChecks`，不会出现“只对 tarball 生效”的规则。
- **诚实标注**：本地源没有可对齐的 `dist.integrity`，`provenance.integrity` 留空，并在 `limits` 写 `integrity-unverified: local directory has no registry digest (compare source.fingerprint instead)`。
- **不缓存**：工作副本随时会变，缓存命中只会给出过时结论。
- 硬上限：2000 个保留文件 / 96MB；单文件超 2MB 仍计入 `payload` 与指纹，但不进代码扫描。

## GitHub 源（0.5.0）

`github:user/repo` 或 `github:user/repo#ref` 走 GitHub API 解析 ref，再下载 codeload 归档：

- **先钉 commit，再下载**：ref 为空时解析 `HEAD`，分支名与 tag 都会先换成 40 位 commit sha；`source.path` 写成 `owner/repo#<sha>`，避免"审的是 main，装的是明天的 main"。
- **指纹是归档的 sha256**：`source.fingerprint` 对下载到的 `.tar.gz` 整体取 sha256（不是解包后内容），安装侧只要拿到同一个 commit 的归档就能对齐。
- **archives 前缀自动剥离**：codeload 归档顶层是 `<repo>-<sha>/`，解包时用 `strip` 去掉；其余检查与 registry tarball 完全同一条路径（`inspectArchive`）。
- **诚实标注**：`limits` 写 `non-registry-source: github commit <sha>; fingerprint is the sha256 of the downloaded archive`，`provenance.integrity` 留空、`maintainers`/`published` 为空（GitHub 没有这些元数据）。
- **不缓存**：仓库随时会动，缓存的"结论"可能与当前分支不符；同一 commit 重审代价只是一次下载。

## 缓存

packument 与报告都做进程内缓存（DSH 宿主是长驻进程，重复审同一个包不必重下几十 MB）：

| 缓存 | 键 | 上限 | TTL |
| --- | --- | --- | --- |
| packument | `registry\|name` | 8 条 | 5 分钟 |
| 报告 | `registry\|name@version\|integrity` | 20 条 | 5 分钟 |

命中时返回克隆并把 `scan.cached` 置 `true`，文本报告在风险行末尾标注 `(cached)`。失败结果不缓存（网络抖动不该被记成结论）；本地目录快照也不缓存（工作副本随时在变）；`clearCache()` 可整体清空。摘要变了缓存键就变，不会被旧报告冒充。

## 测试

```powershell
npm test        # node --test test/，60 个用例，断网可跑
```

用例用自建 ustar 写入器在内存里造 tarball，用 `mkdtemp` 造临时目录，覆盖 tar 解析（前缀剥离、目录跳过、超限截断）、各规则的命中与不命中（含“自家 API key 不算外泄”“注释里的 eval 不算”）、本地源的 spec 归类/跳过规则/指纹稳定性与敏感性/超限文件/符号链接/证据路径、GitHub spec 解析与 API/codeload URL 拼接、版本 diff（新增/消失的规则、hosts、hooks、文件增删改、patch/integrity 变化，以及两个目录的端到端对比）、报告三档判定与文本渲染、输出 schema 的形状一致性。回归基线仍以真实包为准（见下节），两者互补：单测防行为漂移，回归防规则与世界脱节。

## 本地开发安装（重要）

pnpm 的 `file:` 依赖是**拷贝**（profile 里 `nodeLinker: hoisted`）：装完之后改源码不会生效，宿主加载的仍是安装时那份快照。开发期请用 `link:`：

```powershell
dsh plugin --profile desktop add link:D:/Workspace/dsh-vetting --offline
```

`link:` 会在 `<profile>/node_modules/dsh-vetting` 建 junction 指向源码目录，此后改代码只需**重启 DSH**（ESM 在启动时解析并缓存模块，热改文件不会重新加载）。发布到 registry 后再用普通版本依赖即可。

## 规则集

| 规则 | 级别 | 命中 |
| --- | --- | --- |
| `credential-key` | high | `.npmrc` / `id_rsa` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`，且 200 字符内出现文件读取（`readFile` / `createReadStream` / `readdir` / `openSync`）或环境读取（`process.env` / `env[`）；注释里的提及不算 |
| `secret-exfil` | high | 同一文件里读取**系统/他人凭据库**（`.npmrc` / `id_rsa` / `~/.ssh` / `~/.aws`），且 600 字符内出现 `fetch(` / `https.request` / `net.connect` / `new WebSocket(`；注释里的提及不算。**自家 API key 传进 SDK 不算**——那是正常业务，不是外泄 |
| `obfuscation` | high | 连续 8 组以上 `\xNN` 转义（手工或打包器伪造的字节串） |
| `eval-decoded` | high | `eval(` / `new Function(` 与 base64 解码（`atob(` / `Buffer.from(…, 'base64')`）出现在同一处 400 字符内 |
| `patch-inline-js` | high | `cordis.patch.yml` 出现 `!!js` / `!!js-function` 标签（加载期执行任意 JS，等同于任意代码执行）；注释行不计 |
| `patch-security-override` | high | patch 行的 `name:` / `id:` 指向安全相关核心行：`sandbox-policy` / `approval` / `tool-fs` / `system-prompt` / `tools` / `authorization` / `fs-sandbox` / `permission` / `tool-bash` / `tool-pwsh` / `tool-jobs`（按最后一段名、去 `dsh-` 前缀比较） |
| `install-hook` | high / warn | 仅在**安装期**执行的 `preinstall` / `install` / `postinstall`；命令含 curl/wget/node -e/powershell/bash -c/rm -rf/iex 时升为 high |
| `build-script` | info | `prepare` / `prepack` / `prepublish` / `prepublishOnly` / `postpack`——打包或发布时跑，装到机器上不会执行，只做事后留痕 |
| `dynamic-eval` | warn | `eval(` / `new Function(` |
| `destructive-fs` | warn | 删除调用（`rmSync` / `rmdirSync` / `rimraf` / `unlinkSync`）且 160 字符内有 `recursive` / `force` / `rm -rf`——递归删除；`package.json` 不参与（脚本命令由 install-hook / build-script 判） |
| `fs-delete` | info | 删除单个文件（同上调用但没有递归标记）——临时文件清理属常见做法 |
| `raw-socket` | warn | `require('net')` / `from 'net'` / `dgram` |
| `credential-read` | warn | 读取凭据目录（`~/.ssh` / `.ssh/` / `.aws/`），且 300 字符内有文件读取调用——SSH/AWS 管理类插件属正常能力，所以只到 warn |
| `dependency-source` | warn | `dependencies` / `optionalDependencies` / `peerDependencies` 出现 `git+` / `git:` / `github:` / `http(s):` / `file:` / `link:` / `portal:` / `workspace:` 规格（不在 registry 上，无法审计、通常也装不上离线） |
| `manifest-missing-patch` | warn | `dsh.bundle.patch` 声明的文件不在 tarball 里 |
| `manifest-missing-entry` | warn | `exports["."]` 解析到的文件不在 tarball 里（展开 `default` / `import` / `require` 等条件分支） |
| `manifest-missing-client` | warn | `dsh.client.inject` 非空但没有 `./client` 导出，或其目标文件缺失 |
| `credential-word` | info | 出现 `credential` / 凭据字样但没有具体凭据路径 |
| `base64-decode` | info | `atob(` / `Buffer.from(…, 'base64')`——图片与协议载荷也这么做，单独出现不算风险 |
| `child-process` | info | `child_process` / `execSync` / `spawnSync` / `execFile` |
| `install-hook-in-code` | info | 代码里提及 `preinstall` / `postinstall` |
| `dot-env-access` | info | dotenv 文件（`.env` / `.env.local`）——`process.env`、`v.env.X` 这类属性访问不算 |

扫描范围：`.js` `.mjs` `.cjs` `.ts` `.json` `.yml` `.yaml`，单文件 ≤ 2MB；证据取每规则前 3 个文件的首个命中行，行文本压缩空白后截断 90 字符（匹配点不在行首时窗口以 `…` 开头）。

判定粒度：`high` 一律要求「材料 + 动作」同时出现（读凭据要邻近文件/环境读取，外泄要邻近网络调用，混淆求值要邻近 base64 解码），单个关键词只到 `info`；这样中文界面文案里的「凭据」字样不会把插件打成 REJECT。

`patch-*` 与 `manifest-*` 是结构性检查而不是文本规则：前者解析 patch 层本身（这是 bundle 装载期唯一会执行任意代码的入口），后者把 manifest 的声明和 tarball 里真实存在的文件对照——声明了入口却缺文件，插件装上就是坏的。

`EXPECTED_HOSTS`（接入 `dsh.internal` / `www.w3.org` / `localhost` / `127.0.0.1`）只影响 `hosts[].unexpected` 标记，不参与 `verdict`：本地回环与 DSH 内部地址属于正常通信，W3C 域名基本是 SVG 命名空间。

## 判读与处置

`verdict` 是分流的起点，不是结论。工具只做取证与机械判定，背书仍然归人；下面这套读法是工具不做的那部分。

**1. 先看三行**：`verdict` → `install` 段（`spec` + `integrity`，这两个字符串才是你以后要钉住的东西）→ `limits`（有没有打折，见本节末）。

**2. findings 按可信度分层**，不是按计数排优先级：

| 层 | 规则 | 怎么读 |
| --- | --- | --- |
| 结构性（优先，几乎不误报） | `patch-inline-js`、`patch-security-override`、`manifest-missing-*`、`install-hook` | 读原文：patch 层是装载期唯一会执行任意代码的入口，manifest 缺文件则是"装上就是坏的" |
| 材料 + 动作（中高可信） | `credential-key`、`secret-exfil`、`eval-decoded`、`obfuscation` | 命中要求「材料 + 邻近动作」，误报少；但仍要看邻近的是不是真的读取/外发 |
| 能力描述（通常无需动作） | `credential-word`、`child-process`、`base64-decode`、`dot-env-access`、`build-script`、`fs-delete`、`raw-socket` | 只说明"这个插件有这个能力"，归档/终端/头像解析类插件都会命中 |

**3. 处置动作**：

| verdict | 动作 |
| --- | --- |
| `ok` | 直接装，装的时候用 `install.spec`（版本已钉住）；以后想确认"是不是同一份"，比对 `integrity` |
| `review` | 逐条读 warn 的 evidence；warn 全是能力描述类时可按 `ok` 处理，其余按 `reject` 的标准读 |
| `reject` | 读每条 high 的**原文**而不是规则名。只有当你能解释"这段代码为什么必须这么写"才继续 |
| `unknown` | 不算通过。`not-found` 核对包名拼写、`network` 重试、`integrity-mismatch` 直接停、`unsupported-spec` 换来源（clone 后审目录或改用 `github:`） |

**4. 反复出现的良性 high 怎么处理**：工具不保存"已人工确认"，所以同一个包同一版本每次审都会报同一条 high。可验证的做法是拿相邻版本跑 `compare`——`findingsAdded` 为空就说明新版本没有新增风险类别，这比"我记得上次看过"可靠。需要留痕时，把结论（含 `integrity` 与日期）写进被审仓库的 issue 或本地笔记。

**5. `limits` 一律改变结论强度**：

| limits | 影响 |
| --- | --- |
| `integrity-unverified` / `non-registry-source` | 字节没有被 registry 摘要钉住：只证明"这份快照没变过"，不能证明"等于 npm 上那一版" |
| `diff-index-capped` / `local-truncated` | 文件索引触顶，diff 可能多报增删；只按上限内的子集看 |
| `packument-too-large` | `maintainers` / `published` 缺失，provenance 只剩版本与 tarball |
| `compare-skipped` | 没有 diff，只能单点判断 |

**6. 想装但还没底时的隔离试用**：先把 tarball 下到临时目录（`npm pack <spec>`，或直接打开 `install` 段对应的 `https://registry.npmjs.org/<name>/-/<name>-<version>.tgz`）手读 `cordis.patch.yml` 与 `package.json` 的 `dsh` 字段；确认要试装就装，装完立即用 `plugin_manager` 的 `remove_bundle`（或 `dsh plugin --profile <p> remove <name>`）回退，并确认 `dsh.profile.bundles` 里已清干净。

一个真实例子：`dsh-better-sidebar@0.33.0` 的 `patch-inline-js` 来自 `disabled: !!js "[...ctx.loader.entries()].some(…)"`，读过表达式可知是防双载守卫（聚合 bundle 已挂同一包时让位，避免 `duplicate prefix route` 把整棵插件树打挂）；但同一个位置若换成网络请求或文件写入，就不再良性——所以判据是**表达式内容**，不是规则名。

## 回归样本

改动规则或判读口径后跑下面这些，结论应与下表一致（2026-11-30 复核）：

| 样本 | 期望 | 实测 |
| --- | --- | --- |
| `dsh-better-sidebar@0.33.0` | REJECT，主因是 patch 层 | 1 high：`patch-inline-js`（`disabled: !!js "[...ctx.loader.entries()]…"`）；info：`credential-word` ×28、`child-process` ×9、`base64-decode` ×5、`dot-env-access` ×4；hosts 以 github.com ×123 为主 |
| `@vlln/dsh-autofork` | OK | 0 findings |
| `cc-safety-net@2.8.3` | OK（安全工具自身不因正则字面量报警） | 仅 info：`fs-delete` ×1、`child-process` ×6、`credential-word` ×5、`base64-decode` ×4、`dot-env` ×6 |
| `dsh-mcp-connector@0.2.122` | OK（自持 API key 不算外泄） | 仅 info：`credential-word` ×50、`dot-env` ×4、`child-process` ×3、`base64-decode` ×2、`build-script` ×1、`fs-delete` ×1 |
| `@xrn1997/dsh-session-delete@0.11.0` | OK（`prepack` 不算安装钩子） | 仅 info：`build-script` ×1、`credential-word` ×2 |
| `billion-context@0.1.216` | 不因体量失败 | REVIEW，`raw-socket` warn ×1（46MB packument 在 64MB 上限内，未触发 corgi 回退） |
| `file:./`（本仓库自扫） | REVIEW，0 high | `source.kind = directory`、`source.fingerprint` 稳定；仅 `raw-socket` warn ×1（`src/rules.js` 的 pattern 字符串）+ 4 条 info；hooks `none`、bundle `true` |
| `github:fanghengde/dsh-vetting` | 与本仓库自扫同源、REVIEW / 0 high | `source: github fanghengde/dsh-vetting#<sha>`、`fingerprint` 为归档 sha256；finding 与目录自扫一致（证明归档与工作树同源） |
| `dsh-better-sidebar@0.33.0` compare `@0.32.0` | 两版都是 REJECT，差异以文件为主 | `files: +13 -4 ~120`、`integrity: changed`、findings/hosts/hooks 无变化（两版都有同一处 `!!js`）；0.7.0 后 `~120`（原 `~118`）是多抓到的 `.md`/`.d.ts` 同尺寸正文改动 |
| `file:.` compare `github:fanghengde/dsh-vetting#v0.5.0` | 跨来源（目录 vs 归档）且与 `git diff` 一致 | `files: +4 -0 ~14`；`added` 为 `src/diff.js`、`src/files.js`、`test/diff.test.mjs`、`test/files.test.mjs`，`changed` 14 个，两者并集 18 与 `git diff --name-only v0.5.0` 逐一对上（0.7.0 前这里会多报 `icon.svg`/`LICENSE`/`.gitignore`/`.gitattributes`/`docs/HANDOFF.md`） |
| `dsh-plugin-does-not-exist-xyz` | UNKNOWN，不抛异常 | `problem: not-found (… HTTP 404)` |

## 边界

- 受审对象：registry 包、本地目录、GitHub 仓库（`github:user/repo[#ref]`，一次审计对应一个 commit）。`git+https:` / `ssh:` / 远程 tarball URL 仍返回 `problem: "unsupported-spec"` 并在 `reason` 里给出替代做法（`github:` 或 clone 后审目录）。
- 本地目录没有 registry 摘要：它证明“这份快照没变过”，不能证明“等于 npm 上那一版”；GitHub 源同理，commit sha 钉住的是仓库状态，不等于 registry 上那个版本。跨来源比较请同时看 `provenance.version` 与 `source.fingerprint`。
- 不对客户端渲染代码做浏览器环境推断，不做 AST 数据流分析——规则是文本匹配，用于分流「可以装」「需要人看一眼」「别装」，不做证明。
- 硬上限：tarball 40MB（压缩）、解压总量 96MB、单文件 2MB、最多 2000 个保留文件、packument 64MB；本地目录同样 2000 文件 / 96MB；触顶写入 `limits` 而不是抛错。
- packument 超过 64MB 时自动回退到 npm 的 corgi 文档（`application/vnd.npm.install-v1+json`）：仍能定位版本与 tarball，但 `maintainers` / `published` 为空，并在 `limits` 里注明 `packument-too-large`——降级要可见，不能静默。
- 缓存只活在这个进程里（TTL 5 分钟、条目数封顶），不写盘；进程退出即消失。
- 版本 diff 只比“两次审计各自看到的东西”：文本（按内容判定，不靠扩展名）按 UTF-8 解码后折 CRLF 为 LF 再算 sha256，其余按原始字节 sha256——文本折行是为了让 Windows 检出的工作副本与发布归档直接可比，超过 2MB 的文件不做折行。Windows 与 tar 里的路径分隔符已统一成 `/`，同一文件不会因为分隔符不同被算成增删；文件索引与扫描一样封顶 2000 个文件，两侧都按路径序取前 2000，只要树没超过上限比较的就是同一批文件，超出时各自会写 `limits`（`diff-index-capped` / `local-truncated`），diff 可能多报增删。
- `compare` 的两侧各自走完整审计，任一侧失败即跳过 diff（`limits` 写 `compare-skipped`）；同一包的两次审计共享同一个 packument 缓存，但 tarball 各下一次。

## 与 `scripts/dsh-plugin-audit.ps1` 的差异

| 项目 | PowerShell 版 | 本插件 | 说明 |
| --- | --- | --- | --- |
| `.env` 命中 | 归入 `secrets-access`（high） | 拆成 `dot-env-access`（info），且只认 dotenv 文件 | `process.env` / `v.env.X` 是属性访问，不算；凭据部分再拆成 `credential-key`（high，需邻近读取动作）/ `credential-word`（info） |
| 依赖计数 | `@($null.PSObject.Properties).Count` 在字段缺失时得 **1** | 缺失即 **0** | PS 5.1 的 `@($null).Count == 1` 陷阱 |
| `repository` | 原样打印 `git+https://…git` | 去掉 `git+` 前缀与 `.git` 后缀 | 便于直接打开 |
| 临时目录 | `%TEMP%\dsh-audit-*`，finally 删除 | 不落盘（Buffer + zlib + 自写 tar 解析） | 无残留、无中途崩溃遗留 |
| 结论 | 只有原始命中清单 | 追加 `verdict` 三档 + `unexpected` host 标记 | 便于「该不该装」一目了然 |
| 单文件扫描 | 无上限 | 单文件 ≤2MB、最多 2000 条目、总量 96MB | 防 zip bomb / 超长扫描 |

自扫已知现象：本插件自己的 `src/rules.js` 是规则字面量表，`node scripts/smoke.mjs --dir .` 自扫得到 `review`（0 high，warn 仅来自 `raw-socket` 的 pattern 字符串，info 来自规则名与 `install-hook-in-code` 的常量表），hooks `none`、bundle `true`。测试里的攻击样本用 `test/samples.mjs` 在运行时拼装，清理用的 `rmSync` 在测试里以别名调用，所以开发树本身不会被自己的规则打成 REJECT。这是文本匹配的必然结果，不代表插件行为；对外部插件无影响。

判定基线：拿本机已装的 7 个插件跑过一遍（better-sidebar / autofork / cc-safety-net / mcp-connector / session-delete / windows-mcp / billion-context），目前只有 better-sidebar 是 REJECT，且理由是可复现的 `!!js`——噪音水平可用于日常判读。

## 发布

- 包名 `dsh-vetting`（MIT，GitHub `fanghengde/dsh-vetting`）。发布现状：**GitHub 已发布**（`dsh plugin --profile desktop add github:fanghengde/dsh-vetting` 实测可装）；**npm 待账号**，代码与 `publishConfig` 已就绪。
- `publishConfig.registry` 固定 `https://registry.npmjs.org/`——本机 npm 默认走 `registry.npmmirror.com` 镜像，只适合安装，发布必须打到源站。
- 发布前检查：`npm test`（60 个用例、断网可跑）→ `node scripts/smoke.mjs --dir .`（自扫应得 REVIEW、0 high）→ `npm pack --dry-run`（不含 `test/`、`scripts/`、`docs/HANDOFF.md`）。
- 版本策略：`0.x` 阶段 minor 进位表示规则或输出契约变化（新增字段、改 verdict 语义），patch 只修 bug；`schema` 变化（`REPORT_SCHEMA`）必须走 minor，并有 `test/schema.test.mjs` 兜底。
- 本地开发：`dsh plugin --profile desktop add link:D:/Workspace/dsh-vetting --offline`，改完**重启 DSH** 才生效。

