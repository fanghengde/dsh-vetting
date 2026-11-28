#!/usr/bin/env node
/** Dev-only smoke harness: audits one spec or a local directory without the DSH runtime. */

import { readFile, readdir, stat } from 'node:fs/promises'
import path from 'node:path'
import { auditSpec } from '../src/audit.js'
import { collectHosts, buildScriptFindings, buildScriptsOf, hooksOf, hookFindings, scanFiles } from '../src/rules.js'
import { buildReport, emptyReport, renderReport } from '../src/report.js'

const TEXT_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.json', '.yml', '.yaml'])
const SKIP_DIRS = new Set(['node_modules', '.git'])

async function collectLocal (root, files = [], relative = '') {
  const entries = await readdir(path.join(root, relative), { withFileTypes: true })
  for (const entry of entries) {
    const next = relative === '' ? entry.name : `${relative}/${entry.name}`
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue
      await collectLocal(root, files, next)
      continue
    }
    if (!TEXT_EXTENSIONS.has(path.extname(next).toLowerCase())) continue
    const info = await stat(path.join(root, next))
    if (info.size > 2 * 1024 * 1024) continue
    files.push({ path: next, text: await readFile(path.join(root, next), 'utf8') })
  }
  return files
}

async function auditDirectory (dir) {
  const report = emptyReport(dir)
  const files = await collectLocal(dir)
  const manifestFile = files.find(file => file.path === 'package.json')
  if (manifestFile === undefined) throw new Error(`${dir} has no package.json`)
  const pkg = JSON.parse(manifestFile.text)
  const hooks = hooksOf(pkg)
  report.ok = true
  report.provenance.name = typeof pkg.name === 'string' ? pkg.name : ''
  report.provenance.version = typeof pkg.version === 'string' ? pkg.version : ''
  report.provenance.license = typeof pkg.license === 'string' ? pkg.license : ''
  report.provenance.dependencies = Object.keys(pkg.dependencies ?? {}).length
  report.provenance.peerDependencies = Object.keys(pkg.peerDependencies ?? {}).length
  report.hooks = hooks
  const dsh = pkg.dsh !== null && typeof pkg.dsh === 'object' ? pkg.dsh : null
  if (dsh !== null) {
    report.manifest.bundle = dsh.bundle === undefined ? 'false' : 'true'
    report.manifest.patch = JSON.stringify(dsh).slice(0, 400)
  }
  const patchFile = files.find(file => file.path === 'cordis.patch.yml' || file.path === 'cordis.patch.yaml')
  if (patchFile !== undefined) {
    report.manifest.patchRows = patchFile.text.split(/\r?\n/).map(line => line.trim())
      .filter(line => line !== '' && !line.startsWith('#'))
      .slice(0, 25)
  }
  const scanned = files
  report.findings = [...hookFindings(hooks), ...buildScriptFindings(buildScriptsOf(pkg)), ...scanFiles(scanned)]
  report.hosts = collectHosts(scanned)
  report.scan.filesScanned = scanned.length
  report.scan.bytesScanned = scanned.reduce((sum, file) => sum + Buffer.byteLength(file.text), 0)
  report.payload.files = files.length
  return buildReport(report)
}

const argv = process.argv.slice(2)
const json = argv.includes('--json')
const positional = argv.filter(argument => argument !== '--json')
const dirFlag = positional.indexOf('--dir')

try {
  const report = dirFlag >= 0
    ? await auditDirectory(path.resolve(positional[dirFlag + 1] ?? '.'))
    : await auditSpec(positional[0] ?? '')
  if (json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  } else {
    process.stdout.write(`${renderReport(report)}\n`)
  }
  process.exitCode = report.ok ? 0 : 2
} catch (error) {
  process.stderr.write(`smoke failed: ${error instanceof Error ? error.stack : String(error)}\n`)
  process.exitCode = 1
}
