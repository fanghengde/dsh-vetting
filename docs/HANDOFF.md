# HANDOFF：把 plugin-audit 做成 DSH 插件

> 这份文档是给「新会话」的交接说明。目的是让新会话不必重读历史就能直接开工。
> 写于 2026-11-27，DSH 0.2.2-rc.5，profile=desktop，工作区 D:\Workspace。
>
> **2026-11-30 更新**：MVP 与后续阶段（信任层 / 覆盖层 / 工作流层 / 发布层）都已完成，当前版本 0.8.0，工具名 `plugin_vetting`。本文档保留为历史与设计依据；现状、用法与判读口径以 `README.md` 和 `docs/DETAIL.md` 为准。文中「待用户确认的判读技能」一条已作废（见第二节）。

## 一、目标（用户已批准）

把已有的 PowerShell 审查脚本，做成一个**真正的 DSH 插件（bundle）**，对外注册一个 `plugin_audit` 工具，让 Agent 在安装任何第三方插件前能直接调用它拿到结构化结论。

**MVP 范围（只做这些）**
1. Host 半（Node）：`plugin_audit` 工具 + 审查服务
2. 规则集从 PowerShell 版移植过来（安装钩子 / patch 行 / 危险模式 / 外联域名）
3. 结果包含证据（`file:line`）与分级结论，不做"安全/不安全"的二值判断

**明确不做（先不做，避免过度设计）**
- 不做 client/UI 徽章
- 不做 `installBundle` 拦截（硬门禁）
- 不做规则的自定义配置界面

## 二、已有的资产

| 资产 | 路径 | 说明 |
|---|---|---|
| 审查脚本（参考实现） | `D:\Workspace\scripts\dsh-plugin-audit.ps1` | 已跑通，逻辑与输出格式就是移植蓝本 |
| 判读技能 | ~~`~/.dsh/skills/../plugin-vetting`~~ | **已由插件取代（0.8.0）**：取证、规则表、输出格式都成了可复算的代码（`plugin_vetting`），再写一份技能只会与本仓库的规则表形成第二真相源。判读经验已并入 `docs/DETAIL.md` 的「判读与处置」一节 |

脚本当前输出段：`maintainers / published / repository / license / deps` → `INSTALL HOOKS` → `dsh manifest` → `cordis.patch.yml 有效行` → `code scan`（带 file:line）→ `network hosts`。

## 三、技术事实（已核实，别重新查）

### plugin-manager 服务
- `inspect(spec, options)`：安装前读取 spec，返回 `name / version / description / declares bundle / registry / problem`
  - `problem` 取值：`invalid-spec | already-installed | not-found | not-a-package | not-a-bundle | network | unknown`
- `installBundle` 支持 `requestId` / `expected: {name, version}` / `approvedBuilds`
- 事件：`plugin-manager/install-log`、`plugin-manager/install-state`（installing / cancelling / applying）
- **没有公开的 pre-install 拦截钩子** —— 所以 MVP 不做门禁

### 运行时
- Node 24.21.0，pnpm 11.28.5
- DSH 自带 CLI：`D:\Applications\DeepSeek Harness\resources\runtime\cli\bin\dsh.cmd`
- 本地包装法：`dsh.cmd plugin --profile desktop add file:<包目录绝对路径> --offline`
- 插件包内 `package.json` 需要 `"dsh": { "bundle": { "patch": "./cordis.patch.yml" } }`

### 环境坑（都踩过）
1. `app.asar` 里的文件**只能用文件读取工具读**，pwsh / glob / rg 都不行
2. workspace-write 沙箱下 pwsh 的 HTTPS 会失败（`基础连接已经关闭`），要么切危险全权，要么用 web_fetch
3. 写 UTF-8 文件别用 `Set-Content -Encoding UTF8`（会带 BOM，Node 解析报 `Unexpected token '\uFEFF'`），用 `[System.IO.File]::WriteAllText(path, s, [System.Text.UTF8Encoding]::new($false))`
4. PowerShell 里 `Start-Process` 遇到同时存在 `NO_PROXY`/`no_proxy` 会抛 `已添加项。字典中的关键字`，改用 `[System.Diagnostics.Process]::Start`
5. `cc-safety-net` 会拦读 `~/.npmrc` 之类的凭证文件；这是正常防护，不要绕

## 四、建议的实现方案

```
dsh-plugin-audit/
├── package.json          # name: dsh-plugin-audit, dsh.bundle.patch, engines.dsh
├── cordis.patch.yml      # 插入一行：id: plugin-audit, name: dsh-plugin-audit
├── src/
│   ├── plugin.js         # Host 半入口：注册工具 + 服务
│   ├── audit.js          # 核心：inspect → 下载 tarball → 解包 → 跑规则
│   ├── rules.js          # 规则集（正则 + 说明 + 严重度）
│   └── report.js         # 结论分级与输出格式
├── locale/zh.json, en.json
└── docs/DETAIL.md        # 插件页长描述
```

核心流程：
1. `ctx.pluginManager.inspect(spec)` 拿确切 `version` 与 `registry`（别自己拼 URL）
2. 下载 `https://<registry>/<name>/-/<basename>-<version>.tgz`（scoped 包注意路径编码）
3. 解包：优先 `node:zlib` + 依赖 `tar`；也可以调系统 `tar.exe`（Windows 10+ 自带），但要处理跨平台
4. 跑规则，产出：

```json
{
  "spec": "dsh-better-sidebar@0.33.0",
  "provenance": { "maintainers": [], "published": "", "repository": "", "license": "" },
  "hooks": [],
  "manifest": { "bundle": true, "clientInject": [] },
  "findings": [
    { "rule": "child-process", "severity": "info", "count": 9,
      "evidence": [{ "file": "lib/index.js", "line": 6, "text": "import { execFile } from \"node:child_process\"" }] }
  ],
  "hosts": [{ "host": "github.com", "count": 123 }],
  "verdict": "review"   // ok | review | reject
}
```

`verdict` 只给三档：`ok`（无高危项）、`review`（有需人工确认项）、`reject`（命中红线）。**必须带 evidence**，否则不可复核。

## 五、验收标准

1. `plugin_audit` 对 `@vlln/dsh-autofork` 与 `dsh-better-sidebar@0.33.0` 都能返回结果，且结论与 PowerShell 版一致
2. 对不存在的包返回 `not-found`，不抛异常
3. 审计过程不落盘残留（临时目录要清）
4. 插件自身能被体检脚本扫一遍，`INSTALL HOOKS: none`
5. 装进 profile 后 `list_bundles` 能看到，重启后 `plugin_audit` 工具可用

## 六、自举要求

这个插件本身也要过 `dsh-plugin-audit.ps1` 的检查：无安装钩子、依赖尽量少（node 内置 + `tar`）、不联网除了 registry/tarball、不读用户主目录。

## 七、下一步

1. 读本文件 + `D:\Workspace\scripts\dsh-plugin-audit.ps1`
2. 在 `D:\Workspace\dsh-plugin-audit\` 建骨架并 `dsh plugin add file:` 装上
3. 先用最小实现打通"调用工具 → 下载 → 解包 → 输出一个 finding"，再补规则
4. 用两个样本包验收，把结果贴给用户
