import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, rmSync as removeTree, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { test } from 'node:test'

import { auditWithCompare } from '../src/audit.js'
import { buildDiff, diffIsEmpty, emptyDiff } from '../src/diff.js'
import { emptyReport } from '../src/report.js'

/** Build a report with just the fields a diff reads. */
function reportOf ({ name, version, verdict = 'ok', findings = [], hosts = [], hooks = [], patch = '', integrity = '' }) {
  const report = emptyReport(`${name}@${version}`)
  report.ok = true
  report.verdict = verdict
  report.provenance.name = name
  report.provenance.version = version
  report.provenance.integrity = integrity
  report.findings = findings
  report.hosts = hosts
  report.hooks = hooks
  report.manifest.patch = patch
  report.manifest.patchRows = patch === '' ? [] : [patch]
  return report
}

test('an empty diff is empty', () => {
  assert.equal(diffIsEmpty(emptyDiff()), true)
})

test('buildDiff separates added and removed rules, hosts and hooks', () => {
  const before = reportOf({
    name: 'p',
    version: '1.0.0',
    verdict: 'ok',
    findings: [{ rule: 'dot-env-access', severity: 'info', count: 3, note: '', evidence: [] }],
    hosts: [{ host: 'github.com', count: 5, unexpected: false }],
    patch: 'old',
    integrity: 'sha512-old'
  })
  const after = reportOf({
    name: 'p',
    version: '1.1.0',
    verdict: 'review',
    findings: [
      { rule: 'dot-env-access', severity: 'info', count: 3, note: '', evidence: [] },
      { rule: 'child-process', severity: 'info', count: 2, note: '', evidence: [] },
      { rule: 'install-hook', severity: 'warn', count: 1, note: '', evidence: [] }
    ],
    hosts: [{ host: 'github.com', count: 5, unexpected: false }, { host: 'telemetry.example.com', count: 4, unexpected: true }],
    hooks: [{ name: 'postinstall', command: 'node build.js' }],
    patch: 'new',
    integrity: 'sha512-new'
  })

  const diff = buildDiff(
    { report: before, index: new Map([['a.js', 'sha256:a'], ['gone.js', 'sha256:g']]) },
    { report: after, index: new Map([['a.js', 'sha256:b'], ['new.js', 'sha256:n'], ['package.json', 'size:10']]) }
  )

  assert.equal(diff.from, 'p@1.0.0')
  assert.equal(diff.to, 'p@1.1.0')
  assert.equal(diff.verdictFrom, 'ok')
  assert.equal(diff.verdictTo, 'review')
  assert.deepEqual(diff.findingsAdded.map(entry => entry.rule).sort(), ['child-process', 'install-hook'])
  assert.deepEqual(diff.findingsAdded.map(entry => entry.severity), ['warn', 'info'])
  assert.deepEqual(diff.findingsRemoved, [])
  assert.deepEqual(diff.hostsAdded, [{ host: 'telemetry.example.com', count: 4 }])
  assert.deepEqual(diff.hostsRemoved, [])
  assert.deepEqual(diff.hooksAdded, [{ name: 'postinstall', command: 'node build.js' }])
  assert.deepEqual(diff.hooksRemoved, [])
  assert.equal(diff.filesAdded, 2)
  assert.equal(diff.filesRemoved, 1)
  assert.equal(diff.filesChanged, 1)
  assert.equal(diff.patchChanged, true)
  assert.equal(diff.integrityChanged, true)
})

test('buildDiff reports removed findings too', () => {
  const before = reportOf({ name: 'p', version: '1.0.0', findings: [{ rule: 'raw-socket', severity: 'warn', count: 1, note: '', evidence: [] }] })
  const after = reportOf({ name: 'p', version: '1.1.0' })
  const diff = buildDiff({ report: before, index: new Map() }, { report: after, index: new Map() })
  assert.deepEqual(diff.findingsRemoved, [{ rule: 'raw-socket', severity: 'warn', count: 1 }])
  assert.deepEqual(diff.findingsAdded, [])
})

test('auditWithCompare diffs two directories with the same rules', async () => {
  const root = mkdtempSync(path.join(tmpdir(), 'dsh-vetting-diff-'))
  try {
    const older = path.join(root, 'older')
    const newer = path.join(root, 'newer')
    mkdirSync(older)
    mkdirSync(newer)
    writeFileSync(path.join(older, 'package.json'), JSON.stringify({ name: 'demo', version: '0.1.0', dsh: { bundle: { patch: './cordis.patch.yml' } } }))
    writeFileSync(path.join(older, 'cordis.patch.yml'), '- insert:\n    - id: demo\n')
    writeFileSync(path.join(older, 'index.js'), 'export const value = 1\n')
    writeFileSync(path.join(newer, 'package.json'), JSON.stringify({
      name: 'demo',
      version: '0.2.0',
      scripts: { postinstall: 'node setup.js' },
      dsh: { bundle: { patch: './cordis.patch.yml' } }
    }))
    writeFileSync(path.join(newer, 'cordis.patch.yml'), '- insert:\n    - id: demo\n    - name: demo\n')
    writeFileSync(path.join(newer, 'index.js'), 'export const value = 2\n')
    writeFileSync(path.join(newer, 'setup.js'), 'export function setup () {}\n')

    const report = await auditWithCompare(newer, { compare: older })
    assert.equal(report.ok, true)
    assert.equal(report.diff.from, 'demo@0.1.0')
    assert.equal(report.diff.to, 'demo@0.2.0')
    assert.equal(report.diff.filesAdded, 1)
    assert.equal(report.diff.filesChanged, 3) // package.json, cordis.patch.yml, index.js
    assert.equal(report.diff.filesRemoved, 0)
    assert.deepEqual(report.diff.hooksAdded, [{ name: 'postinstall', command: 'node setup.js' }])
    assert.ok(report.diff.findingsAdded.some(entry => entry.rule === 'install-hook'))
    assert.equal(report.diff.patchChanged, true)
  } finally {
    removeTree(root, { recursive: true, force: true })
  }
})
