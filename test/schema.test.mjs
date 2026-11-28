import assert from 'node:assert/strict'
import { test } from 'node:test'
import { REPORT_SCHEMA } from '../src/index.js'
import { emptyReport } from '../src/report.js'

/**
 * Structural validator for the JSON Schema subset the tool output uses
 * (type/required/additionalProperties/items/enum). The host enforces the same
 * schema on every successful call, so drifting shapes must fail here first.
 */
function validate (schema, value, path = '$') {
  const errors = []
  if (schema.type === 'object') {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return [`${path}: expected object`]
    for (const key of schema.required ?? []) {
      if (!(key in value)) errors.push(`${path}.${key}: missing`)
    }
    for (const [key, entry] of Object.entries(value)) {
      const sub = schema.properties?.[key]
      if (sub !== undefined) errors.push(...validate(sub, entry, `${path}.${key}`))
      else if (schema.additionalProperties === false) errors.push(`${path}.${key}: unexpected`)
    }
  } else if (schema.type === 'array') {
    if (!Array.isArray(value)) return [`${path}: expected array`]
    if (schema.items !== undefined) value.forEach((entry, index) => errors.push(...validate(schema.items, entry, `${path}[${index}]`)))
  } else if (schema.type === 'string' && typeof value !== 'string') {
    errors.push(`${path}: expected string`)
  } else if (schema.type === 'integer' && !Number.isInteger(value)) {
    errors.push(`${path}: expected integer`)
  } else if (schema.type === 'boolean' && typeof value !== 'boolean') {
    errors.push(`${path}: expected boolean`)
  }
  if (schema.enum !== undefined && !schema.enum.includes(value)) errors.push(`${path}: not in enum`)
  return errors
}

test('the empty report satisfies the tool output schema', () => {
  assert.deepEqual(validate(REPORT_SCHEMA, emptyReport('x')), [])
})

test('a populated report satisfies the tool output schema', () => {
  const doc = emptyReport('dsh-better-sidebar@0.33.0')
  doc.ok = true
  doc.verdict = 'reject'
  doc.source = { kind: 'directory', path: 'D:\\Workspace\\dsh-vetting', fingerprint: 'sha256:abc', files: 3, bytes: 1024 }
  doc.provenance.name = 'dsh-better-sidebar'
  doc.provenance.version = '0.33.0'
  doc.provenance.maintainers = ['huanlin']
  doc.provenance.integrity = 'sha512-abc'
  doc.provenance.dependencies = 3
  doc.payload = { files: 549, bytes: 21035796 }
  doc.hooks = [{ name: 'postinstall', command: 'node x.js' }]
  doc.manifest = { bundle: 'true', clientInject: ['@deepseek-ai/dsh-client-ui-slots'], patch: '{}', patchRows: ['- insert:'] }
  doc.findings = [{
    rule: 'patch-inline-js',
    severity: 'high',
    count: 1,
    note: 'inline javascript in the cordis patch',
    evidence: [{ file: 'cordis.patch.yml', line: 42, text: 'disabled: !!js "…"' }]
  }]
  doc.hosts = [{ host: 'github.com', count: 123, unexpected: false }]
  doc.scan = { filesScanned: 493, filesSkipped: 56, bytesScanned: 81234, cached: false }
  doc.limits = ['archive-truncated']
  doc.install = {
    spec: 'dsh-better-sidebar@0.33.0',
    registry: 'https://registry.npmjs.org',
    package: 'dsh-better-sidebar',
    version: '0.33.0',
    integrity: 'sha512-abc',
    fingerprint: 'sha256:abc'
  }
  doc.diff = {
    from: 'dsh-better-sidebar@0.32.0',
    to: 'dsh-better-sidebar@0.33.0',
    verdictFrom: 'ok',
    verdictTo: 'reject',
    findingsAdded: [{ rule: 'patch-inline-js', severity: 'high', count: 1 }],
    findingsRemoved: [{ rule: 'dot-env-access', severity: 'info', count: 3 }],
    hostsAdded: [{ host: 'telemetry.example.com', count: 2 }],
    hostsRemoved: [{ host: 'github.com', count: 1 }],
    hooksAdded: [{ name: 'postinstall', command: 'node x.js' }],
    hooksRemoved: [{ name: 'preinstall', command: 'node y.js' }],
    filesAdded: { count: 12, paths: ['src/a.js', 'src/b.js'] },
    filesRemoved: { count: 3, paths: ['docs/old.md'] },
    filesChanged: { count: 2, paths: ['package.json', 'README.md'] },
    patchChanged: true,
    integrityChanged: true
  }

  assert.deepEqual(validate(REPORT_SCHEMA, doc), [])
})

test('schema drift is rejected, not silently accepted', () => {
  const doc = emptyReport('x')
  doc.extra = 1
  delete doc.scan.cached

  const errors = validate(REPORT_SCHEMA, doc)
  assert.ok(errors.some(error => /extra: unexpected/.test(error)))
  assert.ok(errors.some(error => /\$\.scan\.cached: missing/.test(error)))
  assert.ok(errors.some(error => /\$\.verdict: not in enum/.test(error)) === false)
})
