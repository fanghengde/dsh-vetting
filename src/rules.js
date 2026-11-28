/** Pattern rules, install-hook checks and host extraction. Pure functions, no I/O. @module dsh-vetting/rules */

/** Lifecycle scripts npm runs on a consumer's machine during install. */
export const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall']

/** Scripts npm runs when packing, publishing, or preparing a local checkout — not on install. */
export const BUILD_SCRIPTS = ['prepare', 'prepack', 'prepublish', 'prepublishOnly', 'postpack']

/** Shell fragments that turn a lifecycle script into remote code execution. */
const RISKY_HOOK = /curl|wget|Invoke-WebRequest|node\s+-e|powershell|bash\s+-c|rm\s+-rf|iex\b/i

/** Hosts a plugin may legitimately talk to; anything else is reported as unexpected. */
export const EXPECTED_HOSTS = new Set([
  'registry.npmjs.org',
  'api.deepseek.com',
  'dsh.internal',
  'github.com',
  'raw.githubusercontent.com',
  'objects.githubusercontent.com',
  'codeload.github.com',
  'cdn.jsdelivr.net',
  'unpkg.com',
  'www.w3.org',
  'localhost',
  '127.0.0.1'
])

export const SEVERITY_RANK = { high: 0, warn: 1, info: 2 }

/**
 * Declarative scan rules, ported from scripts/dsh-plugin-audit.ps1.
 * `severity` drives the verdict: high => reject, warn => review, info => reported only.
 */
export const RULES = [
  {
    id: 'install-hook-in-code',
    severity: 'info',
    note: 'code mentions an install hook name',
    pattern: 'preinstall|postinstall'
  },
  {
    id: 'child-process',
    severity: 'info',
    note: 'spawns child processes',
    pattern: 'child_process|execSync|spawnSync|execFile'
  },
  {
    id: 'dynamic-eval',
    severity: 'warn',
    note: 'evaluates code built at runtime',
    pattern: '\\beval\\s*\\(|new Function\\s*\\('
  },
  {
    id: 'credential-word',
    severity: 'info',
    note: 'mentions credentials without naming a credential file',
    pattern: '\\bcredential|凭据'
  },
  {
    id: 'dot-env-access',
    severity: 'info',
    note: 'reads dotenv-style configuration',
    // Dotenv *files* only: `process.env` / `v.env.X` are ordinary property access, not file reads.
    pattern: '(?<![\\w$])\\.env\\b'
  },
  {
    id: 'raw-socket',
    severity: 'warn',
    note: 'opens raw network sockets',
    pattern: 'require\\(.net.\\)|from .net.|dgram'
  },
  {
    id: 'obfuscation',
    severity: 'high',
    note: 'hides bytes behind escape sequences',
    pattern: '(?:\\\\x[0-9a-f]{2}){8,}'
  },
  {
    id: 'base64-decode',
    severity: 'info',
    note: 'decodes base64 (images and protocol payloads do this too)',
    pattern: 'atob\\s*\\(|Buffer\\.from\\([^)]*,[^)]*base64'
  }
]

const COMPILED = RULES.map(rule => ({ ...rule, re: new RegExp(rule.pattern) }))

/** Core modules whose patch rows carry security-relevant behaviour. */
export const SECURITY_MODULES = new Set([
  'sandbox-policy',
  'approval',
  'tool-fs',
  'system-prompt',
  'tools',
  'authorization',
  'fs-sandbox',
  'permission',
  'tool-bash',
  'tool-pwsh',
  'tool-jobs'
])

/** YAML tags that make the loader evaluate a string as JavaScript. */
const INLINE_JS_TAG = /!!js(?:-function)?\b|tag:yaml\.org,2002:js/

/** Credential stores owned by the user or other tools: touching them next to a network call is exfiltration. */
const SECRET_PATH = /(?:\/|^|~)\.npmrc|id_rsa|(?:^|[\\/])\.ssh(?:[\\/]|$)|(?:^|[\\/])\.aws(?:[\\/]|$)/gi

/** Ways a file can ship data to a remote endpoint. */
const NETWORK_CALL = /\bfetch\s*\(|https?\.(?:request|get)\s*\(|net\.connect|new\s+WebSocket\s*\(/

/** Runtime code evaluation and the decoding step that usually feeds it. */
const EVAL_CALL = /\beval\s*\(|new Function\s*\(/
const DECODE_CALL = /atob\s*\(|base64/i

/** Credential material whose mere presence in code is worth a high finding. */
const KEY_MATERIAL = /\.npmrc|id_rsa|OPENAI_API_KEY|ANTHROPIC_API_KEY/gi

/** Credential directories: legitimate tools read them, so pair with a file read. */
const CRED_DIR = /~[\\/]\.ssh|\.ssh[\\/]|\.aws[\\/]/gi

/** Filesystem reads, used to tell "reads ~/.ssh" from "mentions ~/.ssh". */
const READ_CALL = /readFileSync|readFile|createReadStream|readdirSync|readdir|openSync|fs\.promises/

/** Environment reads, the other way to reach a key without touching the disk. */
const ENV_READ = /process\.env|env\[|import\.meta\.env/

/**
 * Filesystem deletions: unlinking one temp file is routine, a recursive delete is not.
 * package.json is skipped on purpose — its script commands are judged by the
 * install-hook / build-script rules, which know when they actually run.
 */
const DELETE_CALL = /\b(?:rmSync|rmdirSync|rimraf|unlinkSync)\s*\(/g
const RECURSIVE_DELETE = /\brecursive\b|\bforce\b|--recursive|rm\s+-rf|rimraf/

/** Normalised module name a patch row points at ("@deepseek-ai/dsh-sandbox-policy" -> "sandbox-policy"). */
function moduleKey (value) {
  return value.split('/').pop().toLowerCase().replace(/^dsh-/, '')
}

/** 1-based line number of a character offset. */
function lineAt (text, index) {
  let line = 1
  for (let cursor = 0; cursor < index; cursor++) {
    if (text.charCodeAt(cursor) === 10) line++
  }
  return line
}

/** Trimmed, whitespace-collapsed excerpt of the line containing `index`. */
function excerptAt (text, index) {
  let start = index
  while (start > 0 && text.charCodeAt(start - 1) !== 10) start--
  let end = index
  while (end < text.length && text.charCodeAt(end) !== 10) end++
  const line = text.slice(start, end)
  if (line.length <= 90) return line.trim().replace(/\s+/g, ' ')
  const from = Math.max(0, index - start - 30)
  const window = text.slice(start + from, Math.min(end, index + 60)).trim().replace(/\s+/g, ' ')
  return `${from > 0 ? '…' : ''}${window.length > 90 ? `${window.slice(0, 90)}…` : window}`
}

/** Whether the character at `index` sits inside a comment (JS, YAML or block). */
function inComment (text, index) {
  let start = index
  while (start > 0 && text.charCodeAt(start - 1) !== 10) start--
  const prefix = text.slice(start, index).trimStart()
  return prefix.startsWith('//') || prefix.startsWith('*') || prefix.startsWith('/*') || prefix.startsWith('#')
}

/** Text window around an offset, used for proximity checks. */
function around (text, index, radius) {
  return text.slice(Math.max(0, index - radius), index + radius)
}

/** Whether a network call appears near `index` (inside the same statement block). */
function networkNear (text, index) {
  return NETWORK_CALL.test(around(text, index, 600))
}

/**
 * Run every rule over the collected text files.
 * `count` is the number of matching files, `evidence` the first match of up to
 * `maxEvidence` files (both mirror the PowerShell original).
 */
export function scanFiles (files, maxEvidence = 3) {
  const findings = []
  for (const rule of COMPILED) {
    let count = 0
    const evidence = []
    for (const file of files) {
      const match = rule.re.exec(file.text)
      if (match === null) continue
      count++
      if (evidence.length < maxEvidence) {
        const index = match.index
        evidence.push({ file: file.path, line: lineAt(file.text, index), text: excerptAt(file.text, index) })
      }
    }
    if (count > 0) findings.push({ rule: rule.id, severity: rule.severity, count, note: rule.note, evidence })
  }

  // Compound rule: reading credentials is fine, shipping them out is not.
  let exfilCount = 0
  const exfilEvidence = []
  for (const file of files) {
    SECRET_PATH.lastIndex = 0
    let match
    while ((match = SECRET_PATH.exec(file.text)) !== null) {
      if (inComment(file.text, match.index) || !networkNear(file.text, match.index)) continue
      exfilCount++
      if (exfilEvidence.length < maxEvidence) {
        exfilEvidence.push({ file: file.path, line: lineAt(file.text, match.index), text: excerptAt(file.text, match.index) })
      }
      break
    }
  }
  if (exfilCount > 0) {
    findings.push({
      rule: 'secret-exfil',
      severity: 'high',
      count: exfilCount,
      note: 'touches credential material next to a network call',
      evidence: exfilEvidence
    })
  }

  // Key material in code is never an accident; credential directories need a read.
  let keyCount = 0
  const keyEvidence = []
  let dirCount = 0
  const dirEvidence = []
  for (const file of files) {
    KEY_MATERIAL.lastIndex = 0
    let match
    while ((match = KEY_MATERIAL.exec(file.text)) !== null) {
      const near = around(file.text, match.index, 200)
      if (inComment(file.text, match.index) || !(READ_CALL.test(near) || ENV_READ.test(near))) continue
      keyCount++
      if (keyEvidence.length < maxEvidence) {
        keyEvidence.push({ file: file.path, line: lineAt(file.text, match.index), text: excerptAt(file.text, match.index) })
      }
      break
    }
    CRED_DIR.lastIndex = 0
    while ((match = CRED_DIR.exec(file.text)) !== null) {
      if (inComment(file.text, match.index) || !READ_CALL.test(around(file.text, match.index, 300))) continue
      dirCount++
      if (dirEvidence.length < maxEvidence) {
        dirEvidence.push({ file: file.path, line: lineAt(file.text, match.index), text: excerptAt(file.text, match.index) })
      }
      break
    }
  }
  if (keyCount > 0) {
    findings.push({
      rule: 'credential-key',
      severity: 'high',
      count: keyCount,
      note: 'references a credential file or API key',
      evidence: keyEvidence
    })
  }
  if (dirCount > 0) {
    findings.push({
      rule: 'credential-read',
      severity: 'warn',
      count: dirCount,
      note: 'reads credential directories such as ~/.ssh or ~/.aws',
      evidence: dirEvidence
    })
  }

  // Decoding a payload and then evaluating it is code hidden in plain sight.
  let decodedEvalCount = 0
  const decodedEvalEvidence = []
  for (const file of files) {
    const call = EVAL_CALL.exec(file.text)
    if (call === null || inComment(file.text, call.index) || !DECODE_CALL.test(around(file.text, call.index, 400))) continue
    decodedEvalCount++
    if (decodedEvalEvidence.length < maxEvidence) {
      decodedEvalEvidence.push({ file: file.path, line: lineAt(file.text, call.index), text: excerptAt(file.text, call.index) })
    }
  }
  if (decodedEvalCount > 0) {
    findings.push({
      rule: 'eval-decoded',
      severity: 'high',
      count: decodedEvalCount,
      note: 'evaluates decoded data as code',
      evidence: decodedEvalEvidence
    })
  }

  // Deletions: recursive ones are a warning, single-file ones only a note.
  let recursiveCount = 0
  const recursiveEvidence = []
  let deleteCount = 0
  const deleteEvidence = []
  for (const file of files) {
    if (file.path === 'package.json') continue
    DELETE_CALL.lastIndex = 0
    const call = DELETE_CALL.exec(file.text)
    if (call === null || inComment(file.text, call.index)) continue
    const evidence = { file: file.path, line: lineAt(file.text, call.index), text: excerptAt(file.text, call.index) }
    if (RECURSIVE_DELETE.test(around(file.text, call.index, 160))) {
      recursiveCount++
      if (recursiveEvidence.length < maxEvidence) recursiveEvidence.push(evidence)
    } else {
      deleteCount++
      if (deleteEvidence.length < maxEvidence) deleteEvidence.push(evidence)
    }
  }
  if (recursiveCount > 0) {
    findings.push({
      rule: 'destructive-fs',
      severity: 'warn',
      count: recursiveCount,
      note: 'deletes directories recursively',
      evidence: recursiveEvidence
    })
  }
  if (deleteCount > 0) {
    findings.push({
      rule: 'fs-delete',
      severity: 'info',
      count: deleteCount,
      note: 'deletes files',
      evidence: deleteEvidence
    })
  }

  return sortFindings(findings)
}

/** Dependency specs that bypass the registry, so nobody can audit them. */
const EXOTIC_DEP = /^(?:git\+|git:|github:|https?:|file:|link:|portal:|workspace:)/

/** Dependencies a consumer cannot get from the registry. */
export function dependencyFindings (pkg) {
  const groups = [pkg?.dependencies, pkg?.optionalDependencies, pkg?.peerDependencies]
  const suspicious = []
  for (const group of groups) {
    if (group === null || typeof group !== 'object') continue
    for (const [name, spec] of Object.entries(group)) {
      if (typeof spec === 'string' && EXOTIC_DEP.test(spec) && !suspicious.includes(`${name}@${spec}`)) {
        suspicious.push(`${name}@${spec}`)
      }
    }
  }
  if (suspicious.length === 0) return []
  return [{
    rule: 'dependency-source',
    severity: 'warn',
    count: suspicious.length,
    note: 'depends on specs outside the registry (git / http / file / link / workspace)',
    evidence: suspicious.slice(0, 5).map(text => ({ file: 'package.json', line: 0, text: text.slice(0, 90) }))
  }]
}

/** Stable ordering: severity first, then volume, then rule id. */
export function sortFindings (findings) {
  return findings.slice().sort((left, right) => (SEVERITY_RANK[left.severity] - SEVERITY_RANK[right.severity]) || (right.count - left.count) || left.rule.localeCompare(right.rule))
}

/**
 * Findings from the bundle patch layer: inline JavaScript tags and overrides of
 * security-relevant core rows.
 */
export function patchFindings (patchText, maxEvidence = 3) {
  if (typeof patchText !== 'string' || patchText.trim() === '') return []
  const findings = []
  const lines = patchText.split('\n')
  const jsEvidence = []
  let jsCount = 0
  const securityRows = new Set()
  const securityEvidence = []
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index]
    if (line.trim().startsWith('#')) continue
    if (INLINE_JS_TAG.test(line)) {
      jsCount++
      if (jsEvidence.length < maxEvidence) jsEvidence.push({ file: 'cordis.patch.yml', line: index + 1, text: line.trim().slice(0, 90) })
    }
    const row = /^\s*-?\s*(?:name|id)\s*:\s*['"]?([^\s'"]+)/.exec(line)
    if (row === null) continue
    const key = moduleKey(row[1])
    if (!SECURITY_MODULES.has(key)) continue
    securityRows.add(key)
    if (securityEvidence.length < maxEvidence) securityEvidence.push({ file: 'cordis.patch.yml', line: index + 1, text: line.trim().slice(0, 90) })
  }
  if (jsCount > 0) {
    findings.push({
      rule: 'patch-inline-js',
      severity: 'high',
      count: jsCount,
      note: 'patch layer evaluates inline JavaScript when the bundle loads',
      evidence: jsEvidence
    })
  }
  if (securityRows.size > 0) {
    findings.push({
      rule: 'patch-security-override',
      severity: 'high',
      count: securityRows.size,
      note: `patch layer replaces security-relevant rows: ${[...securityRows].sort().join(', ')}`,
      evidence: securityEvidence
    })
  }
  return findings
}

/** File paths an exports entry may resolve to (expands conditional objects). */
function exportTargets (value, out = []) {
  if (typeof value === 'string') {
    if (value.startsWith('./')) out.push(value.slice(2))
    return out
  }
  if (value !== null && typeof value === 'object') {
    for (const nested of Object.values(value)) exportTargets(nested, out)
  }
  return out
}

/**
 * Structural checks between the manifest and the files actually published.
 * A declared entry that is not in the archive means the bundle cannot load.
 */
export function manifestFindings (pkg, paths) {
  const findings = []
  if (pkg === null || typeof pkg !== 'object') return findings
  const push = (rule, note) => findings.push({
    rule,
    severity: 'warn',
    count: 1,
    note,
    evidence: [{ file: 'package.json', line: 0, text: note }]
  })
  const dsh = pkg.dsh
  const patchPath = typeof dsh?.bundle?.patch === 'string' ? dsh.bundle.patch : ''
  if (patchPath !== '' && !paths.has(patchPath.replace(/^\.\//, ''))) {
    push('manifest-missing-patch', `declares dsh.bundle.patch ${patchPath} but the archive does not contain it`)
  }
  const entry = pkg.exports?.['.']
  if (entry !== undefined) {
    const targets = exportTargets(entry)
    if (targets.length > 0 && !targets.some(target => paths.has(target))) {
      push('manifest-missing-entry', `exports["."] resolves to ${targets.slice(0, 2).join(', ')}, which the archive does not contain`)
    }
  }
  const inject = Array.isArray(dsh?.client?.inject) ? dsh.client.inject : []
  if (inject.length > 0) {
    const clientTargets = exportTargets(pkg.exports?.['./client'])
    if (clientTargets.length === 0) {
      push('manifest-missing-client', 'declares dsh.client.inject but has no "./client" export')
    } else if (!clientTargets.some(target => paths.has(target))) {
      push('manifest-missing-client', `exports["./client"] resolves to ${clientTargets.slice(0, 2).join(', ')}, which the archive does not contain`)
    }
  }
  return findings
}

/** Lifecycle scripts that run on a consumer's machine when the package is installed. */
export function hooksOf (pkg) {
  return declaredScripts(pkg, INSTALL_HOOKS)
}

/** Scripts npm runs at pack/publish (or when preparing a checkout) — not during install. */
export function buildScriptsOf (pkg) {
  return declaredScripts(pkg, BUILD_SCRIPTS)
}

function declaredScripts (pkg, names) {
  const scripts = pkg?.scripts
  if (scripts === null || typeof scripts !== 'object') return []
  const hooks = []
  for (const name of names) {
    const command = scripts[name]
    if (typeof command === 'string' && command.trim() !== '') hooks.push({ name, command: command.trim().slice(0, 200) })
  }
  return hooks
}

/** Findings contributed by the install hooks themselves. */
export function hookFindings (hooks) {
  if (hooks.length === 0) return []
  const risky = hooks.filter(hook => RISKY_HOOK.test(hook.command))
  return [{
    rule: 'install-hook',
    severity: risky.length > 0 ? 'high' : 'warn',
    count: hooks.length,
    note: risky.length > 0
      ? 'install hook fetches or evaluates remote code'
      : 'runs a script on install',
    evidence: hooks.map(hook => ({ file: 'package.json', line: 0, text: `${hook.name}: ${hook.command}` }))
  }]
}

/** Build-time scripts are reported for transparency but never move the verdict. */
export function buildScriptFindings (scripts) {
  if (scripts.length === 0) return []
  return [{
    rule: 'build-script',
    severity: 'info',
    count: scripts.length,
    note: 'runs a script when packing or publishing, not on install',
    evidence: scripts.map(script => ({ file: 'package.json', line: 0, text: `${script.name}: ${script.command}` }))
  }]
}

/** Count external hosts referenced by the scanned text, most frequent first. */
export function collectHosts (files, limit = 12) {
  const counts = new Map()
  const pattern = /https?:\/\/[a-zA-Z0-9.\-]+/g
  for (const file of files) {
    pattern.lastIndex = 0
    let match
    while ((match = pattern.exec(file.text)) !== null) {
      let host
      try {
        host = new URL(match[0]).host.toLowerCase().replace(/\.+$/, '')
      } catch {
        continue
      }
      if (host === '') continue
      counts.set(host, (counts.get(host) ?? 0) + 1)
    }
  }
  return [...counts.entries()]
    .sort((left, right) => (right[1] - left[1]) || left[0].localeCompare(right[0]))
    .slice(0, limit)
    .map(([host, count]) => ({ host, count, unexpected: !EXPECTED_HOSTS.has(host) }))
}
