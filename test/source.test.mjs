import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync as removeTree, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { test } from 'node:test'

import { auditSpec } from '../src/audit.js'
import { classifySpec, fingerprintOf, readDirectorySource } from '../src/source.js'

function fixture (t, files) {
  const root = mkdtempSync(path.join(tmpdir(), 'dsh-vetting-'))
  t.after(() => removeTree(root, { recursive: true, force: true }))
  for (const [relative, content] of Object.entries(files)) {
    const full = path.join(root, relative)
    mkdirSync(path.dirname(full), { recursive: true })
    writeFileSync(full, content)
  }
  return root
}

const MANIFEST = JSON.stringify({
  name: 'fixture-plugin',
  version: '1.2.3',
  license: 'MIT',
  repository: { type: 'git', url: 'git+https://example.com/fixture-plugin.git' },
  dsh: { bundle: { patch: './cordis.patch.yml' } },
  dependencies: { a: '1.0.0' },
  scripts: { postinstall: 'node setup.js' }
}, null, 2)

test('classifySpec separates registry specs from local directories', () => {
  assert.deepEqual(classifySpec('dsh-vetting'), { kind: 'registry', name: 'dsh-vetting', version: undefined })
  assert.deepEqual(classifySpec('@scope/name@1.0.0'), { kind: 'registry', name: '@scope/name', version: '1.0.0' })
  assert.deepEqual(classifySpec('file:./plugin'), { kind: 'directory', path: './plugin' })
  assert.deepEqual(classifySpec('link:../plugin'), { kind: 'directory', path: '../plugin' })
  assert.deepEqual(classifySpec('.\\plugin'), { kind: 'directory', path: '.\\plugin' })
  assert.deepEqual(classifySpec('D:/Workspace/plugin'), { kind: 'directory', path: 'D:/Workspace/plugin' })
  assert.deepEqual(classifySpec('~/plugin'), { kind: 'directory', path: '~/plugin' })
})

test('classifySpec recognises GitHub sources', () => {
  assert.deepEqual(classifySpec('github:fanghengde/dsh-vetting'), { kind: 'github', user: 'fanghengde', repo: 'dsh-vetting', ref: '' })
  assert.deepEqual(classifySpec('github:fanghengde/dsh-vetting#main'), { kind: 'github', user: 'fanghengde', repo: 'dsh-vetting', ref: 'main' })
})

test('classifySpec refuses sources it cannot audit, with an actionable reason', () => {
  for (const spec of ['git+https://example.com/x.git', 'https://example.com/x.tgz']) {
    assert.throws(() => classifySpec(spec), error => error.code === 'unsupported-spec')
  }
  assert.throws(() => classifySpec(''), error => error.code === 'invalid-spec')
})

test('a snapshot skips vendored trees and fingerprints only kept files', t => {
  const root = fixture(t, {
    'package.json': MANIFEST,
    'src/a.js': 'export const a = 1\n',
    'node_modules/dep/index.js': 'module.exports = 1\n',
    '.git/config': '[core]\n',
    'dist/bundle.mjs': 'export {}\n'
  })
  const snapshot = readDirectorySource(root)
  const paths = snapshot.files.map(file => file.path).sort()
  assert.deepEqual(paths, ['dist/bundle.mjs', 'package.json', 'src/a.js'])
  assert.equal(snapshot.filesCount, 3)
  assert.equal(snapshot.skipped, 0)
  assert.match(snapshot.fingerprint, /^sha256:[0-9a-f]{64}$/)
  assert.equal(snapshot.fingerprint, fingerprintOf(snapshot.files))
})

test('the fingerprint changes when content changes and stays stable otherwise', t => {
  const root = fixture(t, { 'package.json': MANIFEST, 'src/a.js': 'export const a = 1\n' })
  const first = readDirectorySource(root).fingerprint
  assert.equal(readDirectorySource(root).fingerprint, first)

  writeFileSync(path.join(root, 'src/a.js'), 'export const a = 2\n')
  const changed = readDirectorySource(root).fingerprint
  assert.notEqual(changed, first)
})

test('files are counted but not scanned when they exceed the per-file cap', t => {
  const big = 'a'.repeat(2 * 1024 * 1024 + 1)
  const root = fixture(t, { 'package.json': MANIFEST, 'huge.js': big })
  const snapshot = readDirectorySource(root)
  assert.equal(snapshot.filesCount, 2)
  assert.equal(snapshot.files.filter(file => typeof file.text === 'string').length, 1)
})

test('symlinks are skipped rather than followed', t => {
  const root = fixture(t, { 'package.json': MANIFEST, 'src/a.js': 'export const a = 1\n' })
  let linked = false
  try {
    symlinkSync(path.join(root, 'src/a.js'), path.join(root, 'link.js'), 'file')
    linked = true
  } catch {
    // Sealing/privilege dependent on Windows; the assertion below only runs when it worked.
  }
  const snapshot = readDirectorySource(root)
  assert.equal(snapshot.files.some(file => file.path === 'link.js'), false)
  if (linked) assert.ok(snapshot.limits.some(limit => limit.startsWith('local-symlinks-skipped')))
})

test('auditing a directory reports provenance, a fingerprint and the same checks', async t => {
  const root = fixture(t, {
    'package.json': MANIFEST,
    'cordis.patch.yml': '- insert:\n    - id: fixture\n      name: fixture-plugin\n',
    'src/a.js': 'import cp from "node:child_process"\n'
  })
  const report = await auditSpec(`file:${root}`)
  assert.equal(report.ok, true, report.reason)
  assert.equal(report.source.kind, 'directory')
  assert.equal(report.source.path, root)
  assert.match(report.source.fingerprint, /^sha256:/)
  assert.equal(report.source.files, 3)
  assert.equal(report.provenance.name, 'fixture-plugin')
  assert.equal(report.provenance.version, '1.2.3')
  assert.equal(report.provenance.license, 'MIT')
  assert.equal(report.provenance.repository, 'https://example.com/fixture-plugin')
  assert.equal(report.provenance.integrity, '')
  assert.ok(report.limits.some(limit => limit.startsWith('integrity-unverified')))
  assert.deepEqual(report.hooks, [{ name: 'postinstall', command: 'node setup.js' }])
  assert.equal(report.verdict, 'review')
  const child = report.findings.find(finding => finding.rule === 'child-process')
  assert.ok(child !== undefined)
  assert.equal(child.evidence[0].file, 'src/a.js')
  assert.equal(child.evidence[0].line, 1)
})

test('a directory without package.json fails as invalid-package, not as a crash', async t => {
  const root = fixture(t, { 'src/a.js': 'export const a = 1\n' })
  const report = await auditSpec(root)
  assert.equal(report.ok, false)
  assert.equal(report.problem, 'invalid-package')
  assert.match(report.reason, /package\.json/)
  assert.equal(report.verdict, 'unknown')
})

test('a missing path fails as not-found', async () => {
  const report = await auditSpec('file:./definitely-missing-dir-1f2e3d')
  assert.equal(report.ok, false)
  assert.equal(report.problem, 'not-found')
  assert.equal(report.verdict, 'unknown')
})
