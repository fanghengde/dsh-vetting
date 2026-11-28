/** File classification shared by the scanner and the version diff. Pure functions. @module dsh-vetting/files */

import { createHash } from 'node:crypto'

/**
 * Extensions whose text is scanned for code patterns. Prose, markup and data
 * files stay out: a README that mentions runtime evaluation is not code that runs.
 */
export const CODE_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.json', '.yml', '.yaml'])

/** Per-file ceiling for content hashing; mirrors the tarball per-file limit. */
export const TEXT_BYTES = 2 * 1024 * 1024

const decoder = new TextDecoder('utf-8', { fatal: true })

/** Lower-cased extension including the dot, or '' when the name has none. */
export function extensionOf (filePath) {
  const dot = filePath.lastIndexOf('.')
  return dot < 0 ? '' : filePath.slice(dot).toLowerCase()
}

/** True when this path belongs in the code scan. */
export function isCodeFile (filePath) {
  return CODE_EXTENSIONS.has(extensionOf(filePath))
}

/**
 * True when the bytes are plausibly text: UTF-8 decodable, no NUL bytes, and
 * inside the per-file cap. Content decides, not the extension, so `.md`, `.svg`
 * and `LICENSE` hash like the text they are.
 * @param {Uint8Array} data
 */
export function isTextual (data) {
  if (!(data instanceof Uint8Array) || data.length === 0 || data.length > TEXT_BYTES) return false
  for (const byte of data) if (byte === 0) return false
  try {
    decoder.decode(data)
    return true
  } catch {
    return false
  }
}

/**
 * Content token for text: the hash of the decoded text with CRLF folded to LF, so
 * a Windows checkout and a published tarball compare equal.
 * @param {Uint8Array} data
 */
export function textToken (data) {
  const text = decoder.decode(data).replace(/\r\n/g, '\n')
  return `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`
}

/**
 * The token one file contributes to a version diff, decided by content so a
 * directory snapshot and a published archive agree byte for byte: text is hashed
 * with CRLF folded to LF (a checkout and a tarball must compare equal), and any
 * other content is hashed as raw bytes. Only when the bytes are unavailable does
 * it fall back to the header size.
 * @param {Uint8Array|undefined} data - the file's bytes.
 * @param {number} [size] - header byte length, the fallback when data is absent.
 */
export function fileToken (data, size) {
  if (!(data instanceof Uint8Array) || data.length === 0) return `size:${size ?? 0}`
  if (isTextual(data)) return textToken(data)
  return `sha256:${createHash('sha256').update(data).digest('hex')}`
}
