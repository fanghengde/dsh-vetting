import assert from 'node:assert/strict'
import { test } from 'node:test'
import { emptyDiff } from '../src/diff.js'
import { buildReport, emptyReport, renderReport, verdictOf } from '../src/report.js'

function report (mutate) {
  const base = emptyReport('x@1.0.0')
  base.ok = true
  if (mutate !== undefined) mutate(base)
  return buildReport(base)
}

test('the report shape carries integrity and cache fields from the start', () => {
  const base = emptyReport('x')

  assert.equal(base.provenance.integrity, '')
  assert.equal(base.scan.cached, false)
  assert.equal(base.verdict, 'unknown')
})

test('verdict marks rejection on a high finding', () => {
  const value = report(doc => {
    doc.findings.push({ rule: 'r', severity: 'high', count: 1, note: '', evidence: [] })
  })

  assert.equal(value.verdict, 'reject')
})

test('warnings, hooks and non-bundle manifests need review', () => {
  assert.equal(report(doc => doc.findings.push({ rule: 'r', severity: 'warn', count: 1, note: '', evidence: [] })).verdict, 'review')
  assert.equal(report(doc => doc.hooks.push({ name: 'postinstall', command: 'node x.js' })).verdict, 'review')
  assert.equal(report(doc => { doc.manifest.bundle = 'false' }).verdict, 'review')
})

test('a clean audit is ok and a failed audit stays unknown', () => {
  assert.equal(report().verdict, 'ok')
  assert.equal(verdictOf({ ok: false, findings: [], hooks: [], manifest: { bundle: '' } }), 'unknown')
})

test('rendered text names the verdict and the failure reason', () => {
  const clean = renderReport(report(doc => {
    doc.provenance.name = 'dsh-better-sidebar'
    doc.provenance.version = '0.33.0'
    doc.provenance.integrity = 'sha512-abc'
  }))
  assert.match(clean, /dsh-better-sidebar@0\.33\.0 {2}-> {2}OK/)
  assert.match(clean, /integrity: {3}sha512-abc/)
  assert.match(clean, /install hooks\n {2}none/)

  const failed = renderReport({ ...emptyReport('nope'), problem: 'not-found', reason: 'HTTP 404' })
  assert.match(failed, /nope {2}-> {2}UNKNOWN/)
  assert.match(failed, /problem: not-found \(HTTP 404\)/)
})

test('cached reports say so on the risk line', () => {
  const text = renderReport(report(doc => { doc.scan.cached = true }))
  assert.match(text, /payload 0 files, 0 B \(cached\)/)
})

test('a diff renders changed paths and truncates the list', () => {
  const doc = report(d => {
    d.diff = { ...emptyDiff(), from: 'registry:pkg@0.9.0', to: 'registry:pkg@1.0.0' }
    d.diff.filesChanged = { count: 12, paths: ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j'] }
    d.diff.filesAdded = { count: 1, paths: ['new.js'] }
  })
  const text = renderReport(doc)
  assert.match(text, /compare {2}registry:pkg@0\.9\.0 {2}-> {2}registry:pkg@1\.0\.0/)
  assert.match(text, /files: {4}\+1 -0 ~12/)
  assert.match(text, / {2}added: {4}new\.js\n/)
  assert.match(text, /changed: {2}a, b, c, d, e, f, g, h, i, j \(\+2 more\)/)
})

