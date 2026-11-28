import assert from 'node:assert/strict'
import { test } from 'node:test'

import { CODE_EXTENSIONS, extensionOf, indexToken, isCodeFile, isTextual } from '../src/files.js'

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

test('a text token is a content hash, a binary token is its size', () => {
  const text = Buffer.from('hello\n')
  const binary = Buffer.from([0x00, 0x01, 0x02, 0x03, 0x04])
  assert.match(indexToken(text, text.length), /^sha256:[0-9a-f]{64}$/)
  assert.equal(indexToken(binary, binary.length), 'size:5')
  assert.equal(indexToken(undefined, 42), 'size:42')
})

test('the same bytes always produce the same token', () => {
  const bytes = Buffer.from('{"a":1}\n')
  assert.equal(indexToken(Buffer.from(bytes), bytes.length), indexToken(Buffer.from(bytes), bytes.length))
})
