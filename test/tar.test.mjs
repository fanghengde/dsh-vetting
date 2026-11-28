import assert from 'node:assert/strict'
import { test } from 'node:test'
import { walkTar } from '../src/tar.js'
import { makeTar, makeTarball } from './helpers.mjs'

test('strips the npm package/ prefix and reads payloads', () => {
  const archive = walkTar(makeTar([
    { path: 'package/package.json', data: '{"name":"x"}' },
    { path: 'package/src/index.js', data: 'export const a = 1\n' }
  ]), { want: () => true })

  assert.deepEqual(archive.files.map(file => file.path), ['package.json', 'src/index.js'])
  assert.equal(archive.files[0].data.toString('utf8'), '{"name":"x"}')
  assert.equal(archive.entries, 2)
  assert.equal(archive.truncated, false)
})

test('want() filters payloads but every entry still counts', () => {
  const seen = []
  const archive = walkTar(makeTar([
    { path: 'package/package.json', data: '{"name":"x"}' },
    { path: 'package/README.md', data: '# x' },
    { path: 'package/icon.png', data: Buffer.from([0x89, 0x50, 0x4e, 0x47]) }
  ]), { want: path => path.endsWith('.json'), onEntry: path => seen.push(path) })

  assert.deepEqual(archive.files.map(file => file.path), ['package.json'])
  assert.deepEqual(seen, ['package.json', 'README.md', 'icon.png'])
  assert.equal(archive.skipped, 2)
})

test('skips directory entries', () => {
  const archive = walkTar(makeTar([
    { path: 'package/', type: '5' },
    { path: 'package/index.js', data: 'x' }
  ]), { want: () => true })

  assert.deepEqual(archive.files.map(file => file.path), ['index.js'])
})

test('over-budget archives truncate instead of throwing', () => {
  const archive = walkTar(makeTar([
    { path: 'a.js', data: 'a'.repeat(900) },
    { path: 'b.js', data: 'b'.repeat(900) }
  ]), { maxBytes: 1000, want: () => true })

  assert.equal(archive.truncated, true)
  assert.match(archive.error, /exceeds/)
  assert.ok(archive.files.length < 2)
})

test('entry cap truncates with a named error', () => {
  const archive = walkTar(makeTar([
    { path: 'a.js', data: 'a' },
    { path: 'b.js', data: 'b' },
    { path: 'c.js', data: 'c' }
  ]), { maxEntries: 2, want: () => true })

  assert.equal(archive.truncated, true)
  assert.equal(archive.files.length, 2)
  assert.match(archive.error, /kept-file limit/)
})

test('garbage input reports an error and no files', () => {
  const archive = walkTar(Buffer.alloc(2048, 0x41), { want: () => true })

  assert.equal(archive.files.length, 0)
  assert.ok(archive.error !== '' || archive.entries === 0)
})
