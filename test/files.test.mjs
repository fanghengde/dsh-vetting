import assert from 'node:assert/strict'
import { test } from 'node:test'

import { CODE_EXTENSIONS, extensionOf, fileToken, isCodeFile, isTextual, textToken } from '../src/files.js'

test('extensionOf lower-cases and keeps the dot', () => {
  assert.equal(extensionOf('src/A.JS'), '.js')
  assert.equal(extensionOf('LICENSE'), '')
  assert.equal(extensionOf('.gitignore'), '.gitignore')
})

test('code files are the ones the scanner understands', () => {
  assert.equal(isCodeFile('src/index.mjs'), true)
  assert.equal(isCodeFile('cordis.patch.yml'), true)
  assert.equal(isCodeFile('README.md'), false)
  assert.equal(isCodeFile('icon.svg'), false)
  assert.equal(CODE_EXTENSIONS.has('.ts'), true)
})

test('textual detection follows content, not the extension', () => {
  assert.equal(isTextual(Buffer.from('# title\nprose\n')), true)
  assert.equal(isTextual(Buffer.from('[]')), true)
  assert.equal(isTextual(Buffer.from([0x00, 0x01, 0x02])), false)
  assert.equal(isTextual(Buffer.from([0xc3, 0x28])), false) // invalid UTF-8
  assert.equal(isTextual(Buffer.alloc(0)), false)
})

test('text and binary both get a content hash, and only missing bytes fall back to size', () => {
  const text = Buffer.from('hello\n')
  const binary = Buffer.from([0x00, 0x01, 0x02, 0x03, 0x04])
  assert.match(fileToken(text, text.length), /^sha256:[0-9a-f]{64}$/)
  assert.match(fileToken(binary, binary.length), /^sha256:[0-9a-f]{64}$/)
  assert.notEqual(fileToken(binary, binary.length), fileToken(Buffer.from([0x00, 0x01, 0x02, 0x03, 0x05]), 5))
  assert.equal(fileToken(undefined, 42), 'size:42')
})

test('CRLF is folded so a Windows checkout and a tarball agree', () => {
  const lf = Buffer.from('# title\nprose\n')
  const crlf = Buffer.from('# title\r\nprose\r\n')
  assert.equal(textToken(crlf), textToken(lf))
  assert.equal(fileToken(crlf, crlf.length), fileToken(lf, lf.length))
  assert.notEqual(fileToken(lf, lf.length), fileToken(Buffer.from('# title\nprose!\n'), 15))
})

test('the 2 MB cap decides whether CRLF folding applies', () => {
  const size = 2 * 1024 * 1024
  const atCap = Buffer.from('\r\n'.repeat(size / 2))
  const atCapLf = Buffer.from('\n'.repeat(size / 2))
  assert.equal(isTextual(atCap), true)
  assert.equal(textToken(atCap), textToken(atCapLf))

  const overCap = Buffer.concat([atCap, Buffer.from('a')])
  const overCapLf = Buffer.concat([atCapLf, Buffer.from('a')])
  assert.equal(isTextual(overCap), false)
  assert.notEqual(fileToken(overCap, overCap.length), fileToken(overCapLf, overCapLf.length))
})

test('the same bytes always produce the same token', () => {
  const bytes = Buffer.from('{"a":1}\n')
  assert.equal(fileToken(Buffer.from(bytes), bytes.length), fileToken(Buffer.from(bytes), bytes.length))
})
