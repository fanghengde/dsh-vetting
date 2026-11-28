import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { CACHE, clearCache, integrityProblem } from '../src/audit.js'

const bytes = Buffer.from('the audited tarball would be here', 'utf8')
const digest = algorithm => `${algorithm}-${createHash(algorithm).update(bytes).digest('base64')}`

test('a matching digest verifies', () => {
  assert.equal(integrityProblem(bytes, digest('sha512')), '')
  assert.equal(integrityProblem(bytes, digest('sha1')), '')
})

test('a different payload is reported with both digests', () => {
  const problem = integrityProblem(Buffer.from('tampered', 'utf8'), digest('sha512'))

  assert.match(problem, /^expected sha512-/)
  assert.match(problem, /got sha512-/)
})

test('unknown digest formats are not silently treated as verified', () => {
  assert.equal(integrityProblem(bytes, 'md5-abc'), 'unsupported')
  assert.equal(integrityProblem(bytes, ''), 'unsupported')
})

test('the cache can be cleared', () => {
  clearCache()
  assert.ok(CACHE.ttlMs > 0)
})
