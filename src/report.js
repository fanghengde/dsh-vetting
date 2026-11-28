/** Report assembly and text rendering. @module dsh-vetting/report */

import { emptyDiff } from './diff.js'

/** The fixed report shape: every field always exists, unknown values stay empty. */
export function emptyReport (spec) {
  return {
    ok: false,
    spec: typeof spec === 'string' ? spec : '',
    source: { kind: '', path: '', fingerprint: '', files: 0, bytes: 0 },
    install: { spec: '', registry: '', package: '', version: '', integrity: '', fingerprint: '' },
    verdict: 'unknown',
    problem: '',
    reason: '',
    provenance: {
      name: '',
      version: '',
      maintainers: [],
      published: '',
      repository: '',
      license: '',
      integrity: '',
      dependencies: 0,
      peerDependencies: 0
    },
    payload: { files: 0, bytes: 0 },
    hooks: [],
    manifest: { bundle: '', clientInject: [], patch: '', patchRows: [] },
    findings: [],
    hosts: [],
    scan: { filesScanned: 0, filesSkipped: 0, bytesScanned: 0, cached: false },
    limits: [],
    diff: emptyDiff()
  }
}

/**
 * The copy-pasteable install identity: one `name@version` plus the digest that
 * pins it. Empty `spec` means "there is nothing to install from the registry".
 */
export function installOf (report) {
  const registry = report.source.kind === 'registry' ? report.source.path : ''
  const name = report.provenance.name
  const version = report.provenance.version
  return {
    spec: report.ok && registry !== '' && name !== '' && version !== '' ? `${name}@${version}` : '',
    registry,
    package: name,
    version,
    integrity: report.provenance.integrity,
    fingerprint: report.source.fingerprint
  }
}

/** `unknown` when the audit failed; high => reject, warn-level signal => review. */
export function verdictOf (report) {
  if (!report.ok) return 'unknown'
  if (report.findings.some(finding => finding.severity === 'high')) return 'reject'
  const warned = report.findings.some(finding => finding.severity === 'warn')
  if (warned || report.hooks.length > 0 || report.manifest.bundle === 'false') return 'review'
  return 'ok'
}

/** Finalize a partially filled report: compute the verdict and return it. */
export function buildReport (report) {
  report.verdict = verdictOf(report)
  report.install = installOf(report)
  return report
}

function severityCounts (findings) {
  const counts = { high: 0, warn: 0, info: 0 }
  for (const finding of findings) {
    if (finding.severity in counts) counts[finding.severity] += 1
  }
  return counts
}

function formatBytes (bytes) {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`
}

/** One `added:/removed:/changed:` line, only when that bucket is non-empty. */
function pushFileList (lines, label, bucket) {
  if (bucket.count === 0) return
  const extra = bucket.count - bucket.paths.length
  lines.push(`${label}${bucket.paths.join(', ')}${extra > 0 ? ` (+${extra} more)` : ''}`)
}

/** Render the report as the compact sectioned text the PowerShell script produced. */
export function renderReport (report) {
  const lines = []
  const name = report.provenance.name === '' ? report.spec : report.provenance.name
  const version = report.provenance.version === '' ? '' : `@${report.provenance.version}`
  lines.push(`${name}${version}  ->  ${report.verdict.toUpperCase()}`)
  if (!report.ok) {
    lines.push(`problem: ${report.problem}${report.reason === '' ? '' : ` (${report.reason})`}`)
    return lines.join('\n')
  }

  const counts = severityCounts(report.findings)
  const cached = report.scan.cached ? ' (cached)' : ''
  lines.push(`risk: ${counts.high} high, ${counts.warn} warn, ${counts.info} info | files ${report.scan.filesScanned}, scanned ${formatBytes(report.scan.bytesScanned)} | payload ${report.payload.files} files, ${formatBytes(report.payload.bytes)}${cached}`)
  lines.push('')
  if (report.source.kind !== '') {
    lines.push(`source: ${report.source.kind}${report.source.path === '' ? '' : ` ${report.source.path}`}`)
    if (report.source.fingerprint !== '') lines.push(`  fingerprint: ${report.source.fingerprint}`)
  }

  const install = report.install
  lines.push('install')
  lines.push(`  spec:        ${install.spec === '' ? '-' : install.spec}`)
  if (install.registry !== '') lines.push(`  registry:    ${install.registry}`)
  if (install.integrity !== '') lines.push(`  integrity:   ${install.integrity}`)
  if (install.registry === '' && install.fingerprint !== '') {
    lines.push('  note:        not installable from a registry; match source.fingerprint instead')
  }
  lines.push('')

  const provenance = report.provenance
  lines.push('provenance')
  lines.push(`  maintainers: ${provenance.maintainers.length === 0 ? '-' : provenance.maintainers.join(', ')}`)
  lines.push(`  published:   ${provenance.published === '' ? '-' : provenance.published}`)
  lines.push(`  repository:  ${provenance.repository === '' ? '-' : provenance.repository}`)
  lines.push(`  license:     ${provenance.license === '' ? '-' : provenance.license}`)
  lines.push(`  deps:        ${provenance.dependencies} (peer ${provenance.peerDependencies})`)
  lines.push('')

  lines.push('install hooks')
  if (report.hooks.length === 0) {
    lines.push('  none')
  } else {
    for (const hook of report.hooks) lines.push(`  ${hook.name}: ${hook.command}`)
  }
  lines.push('')

  lines.push('dsh manifest')
  lines.push(`  bundle: ${report.manifest.bundle === '' ? 'not declared' : report.manifest.bundle}`)
  if (report.manifest.clientInject.length > 0) lines.push(`  client inject: ${report.manifest.clientInject.join(', ')}`)
  if (report.manifest.patch !== '') lines.push(`  dsh: ${report.manifest.patch}`)
  if (report.manifest.patchRows.length > 0) {
    lines.push('  cordis.patch.yml:')
    for (const row of report.manifest.patchRows) lines.push(`    ${row}`)
  } else {
    lines.push('  cordis.patch.yml: none')
  }
  lines.push('')

  lines.push('code scan')
  if (report.findings.length === 0) {
    lines.push('  no pattern hits')
  } else {
    for (const finding of report.findings) {
      lines.push(`  [${finding.severity}] ${finding.rule} x${finding.count}  ${finding.note}`)
      for (const item of finding.evidence) {
        lines.push(`    ${item.file}${item.line > 0 ? `:${item.line}` : ''}  ${item.text}`)
      }
    }
  }
  lines.push('')

  lines.push('network hosts')
  if (report.hosts.length === 0) {
    lines.push('  none')
  } else {
    for (const host of report.hosts) lines.push(`  ${host.host} x${host.count}${host.unexpected ? '  (unexpected)' : ''}`)
  }

  if (report.diff.from !== '') {
    lines.push('')
    lines.push(`compare  ${report.diff.from}  ->  ${report.diff.to}`)
    lines.push(`  verdict:  ${report.diff.verdictFrom} -> ${report.diff.verdictTo}`)
    for (const entry of report.diff.findingsAdded) lines.push(`  + [${entry.severity}] ${entry.rule} x${entry.count}`)
    for (const entry of report.diff.findingsRemoved) lines.push(`  - [${entry.severity}] ${entry.rule} x${entry.count}`)
    for (const entry of report.diff.hostsAdded) lines.push(`  + host ${entry.host} x${entry.count}`)
    for (const entry of report.diff.hostsRemoved) lines.push(`  - host ${entry.host} x${entry.count}`)
    for (const entry of report.diff.hooksAdded) lines.push(`  + hook ${entry.name}: ${entry.command}`)
    for (const entry of report.diff.hooksRemoved) lines.push(`  - hook ${entry.name}: ${entry.command}`)
    lines.push(`  files:    +${report.diff.filesAdded.count} -${report.diff.filesRemoved.count} ~${report.diff.filesChanged.count}`)
    pushFileList(lines, '  added:    ', report.diff.filesAdded)
    pushFileList(lines, '  removed:  ', report.diff.filesRemoved)
    pushFileList(lines, '  changed:  ', report.diff.filesChanged)
    if (report.diff.patchChanged) lines.push('  patch:    changed')
    if (report.diff.integrityChanged) lines.push('  integrity: changed')
  }

  if (report.limits.length > 0) {
    lines.push('')
    lines.push(`limits hit: ${report.limits.join(', ')}`)
  }

  return lines.join('\n')
}
