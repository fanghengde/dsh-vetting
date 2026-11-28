import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, rmSync as removeTree, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { test } from 'node:test'

import { gunzipSync } from 'node:zlib'

import { auditWithCompare, fillArchiveIndex } from '../src/audit.js'
import { buildDiff, diffIsEmpty, emptyDiff } from '../src/diff.js'
import { fileToken } from '../src/files.js'
import { emptyReport } from '../src/report.js'
import { readDirectorySource } from '../src/source.js'
import { walkTar } from '../src/tar.js'
import { makeTarball } from './helpers.mjs'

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
  assert.deepEqual(diff.filesAdded, { count: 2, paths: ['new.js', 'package.json'] })
  assert.deepEqual(diff.filesRemoved, { count: 1, paths: ['gone.js'] })
  assert.deepEqual(diff.filesChanged, { count: 1, paths: ['a.js'] })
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
    assert.equal(report.diff.from, 'directory:demo@0.1.0')
    assert.equal(report.diff.to, 'directory:demo@0.2.0')
    assert.deepEqual(report.diff.filesAdded, { count: 1, paths: ['setup.js'] })
    assert.equal(report.diff.filesChanged.count, 3) // package.json, cordis.patch.yml, index.js
    assert.deepEqual(report.diff.filesChanged.paths, ['cordis.patch.yml', 'index.js', 'package.json'])
    assert.equal(report.diff.filesRemoved.count, 0)
    assert.deepEqual(report.diff.hooksAdded, [{ name: 'postinstall', command: 'node setup.js' }])
    assert.ok(report.diff.findingsAdded.some(entry => entry.rule === 'install-hook'))
    assert.equal(report.diff.patchChanged, true)
  } finally {
    removeTree(root, { recursive: true, force: true })
  }
})

/** Two directories that differ only in ways a token scheme has to get right. */
function crossKindTrees () {
  const root = mkdtempSync(path.join(tmpdir(), 'dsh-vetting-tokens-'))
  const older = path.join(root, 'older')
  const newer = path.join(root, 'newer')
  for (const dir of [older, newer]) mkdirSync(dir, { recursive: true })
  const manifest = version => JSON.stringify({ name: 'demo', version, dsh: { bundle: { patch: './cordis.patch.yml' } } })
  const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02, 0x03, 0x00])
  for (const dir of [older, newer]) {
    writeFileSync(path.join(dir, 'cordis.patch.yml'), '- insert:\n    - id: demo\n')
    writeFileSync(path.join(dir, 'icon.png'), png)
  }
  writeFileSync(path.join(older, 'package.json'), manifest('0.1.0'))
  writeFileSync(path.join(newer, 'package.json'), manifest('0.2.0'))
  // Prose that no code rule scans, changed without changing its length.
  writeFileSync(path.join(older, 'README.md'), '# demo\nA\n')
  writeFileSync(path.join(newer, 'README.md'), '# demo\nB\n')
  return { root, older, newer }
}

test('a prose file changed at the same size is still reported', async () => {
  const { root, older, newer } = crossKindTrees()
  try {
    const report = await auditWithCompare(newer, { compare: older })
    assert.deepEqual(report.diff.filesChanged.paths, ['README.md', 'package.json'])
  } finally {
    removeTree(root, { recursive: true, force: true })
  }
})

test('an unchanged binary file is never reported as changed', async () => {
  const { root, older, newer } = crossKindTrees()
  try {
    const report = await auditWithCompare(newer, { compare: older })
    assert.equal(report.diff.filesChanged.paths.includes('icon.png'), false)
    assert.equal(report.diff.filesAdded.count, 0)
    assert.equal(report.diff.filesRemoved.count, 0)
  } finally {
    removeTree(root, { recursive: true, force: true })
  }
})

test('a binary file edited at the same size is reported', async () => {
  const root = mkdtempSync(path.join(tmpdir(), 'dsh-vetting-binary-'))
  try {
    const older = path.join(root, 'older')
    const newer = path.join(root, 'newer')
    for (const [dir, byte] of [[older, 0x01], [newer, 0x02]]) {
      mkdirSync(dir)
      writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '0.1.0', dsh: { bundle: { patch: './cordis.patch.yml' } } }))
      writeFileSync(path.join(dir, 'cordis.patch.yml'), '- insert:\n    - id: demo\n')
      writeFileSync(path.join(dir, 'blob.bin'), Buffer.from([0x00, 0x10, byte]))
    }
    const report = await auditWithCompare(newer, { compare: older })
    assert.deepEqual(report.diff.filesChanged.paths, ['blob.bin'])
  } finally {
    removeTree(root, { recursive: true, force: true })
  }
})

/**
 * A directory snapshot compared with a published archive, which is the pairing the
 * token scheme exists for: the archive keeps bytes only for the files it scans, so
 * an index built from `want()` alone reports every prose and binary file as changed.
 */
test('comparing a directory with an archive reports only what really changed', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'dsh-vetting-crosskind-'))
  try {
    const workspace = path.join(root, 'workspace')
    mkdirSync(workspace)
    const manifest = JSON.stringify({ name: 'demo', version: '0.2.0', dsh: { bundle: { patch: './cordis.patch.yml' } } })
    const patch = '- insert:\n    - id: demo\n'
    const license = 'MIT\n'
    const readme = '# demo\nA\n'
    const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02, 0x03, 0x00])
    const files = {
      'package.json': manifest,
      'cordis.patch.yml': patch,
      'LICENSE': license,
      'README.md': readme,
      'icon.png': png,
      'index.js': 'export const value = 1\n'
    }
    for (const [name, bytes] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(workspace, name)), { recursive: true })
      writeFileSync(path.join(workspace, name), bytes)
    }

    const archive = makeTarball(files)
    const asSnapshot = readDirectorySource(workspace)
    const directoryIndex = new Map(asSnapshot.files.map(file => [file.path, file.token]))
    const indexOf = tarball => {
      const collected = new Map()
      walkTar(gunzipSync(tarball), { strip: 'package/', onEntry: (name, size, data) => collected.set(name, fileToken(data, size)) })
      const index = new Map()
      fillArchiveIndex(collected, index)
      return index
    }
    const archiveIndex = indexOf(archive)

    const older = { report: { ...emptyReport(), source: { kind: 'registry', path: 'https://registry.npmjs.org' } }, index: archiveIndex }
    const newer = { report: { ...emptyReport(), source: { kind: 'directory', path: workspace } }, index: directoryIndex }
    const identical = buildDiff(older, newer)
    assert.equal(identical.filesAdded.count, 0)
    assert.equal(identical.filesRemoved.count, 0)
    assert.deepEqual(identical.filesChanged, { count: 0, paths: [] })

    // Same archive, one prose byte different and the same length.
    const edited = { ...files, 'README.md': '# demo\nB\n' }
    const moved = buildDiff({ ...older, index: indexOf(makeTarball(edited)) }, newer)
    assert.deepEqual(moved.filesChanged.paths, ['README.md'])
  } finally {
    removeTree(root, { recursive: true, force: true })
  }
})

test('the archive index keeps the first 2000 paths and counts the rest', () => {
  const collected = new Map()
  for (let index = 0; index < 2101; index += 1) collected.set(`f${String(index).padStart(4, '0')}.txt`, `size:${index}`)
  const index = new Map()
  const dropped = fillArchiveIndex(collected, index)
  assert.equal(dropped, 101)
  assert.equal(index.size, 2000)
  assert.equal([...index.keys()][0], 'f0000.txt')
  assert.equal([...index.keys()].at(-1), 'f1999.txt')
})
