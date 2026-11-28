/** Test fixtures: build real ustar archives in memory, no network, no temp files. */

import { gzipSync } from 'node:zlib'

function writeString (buffer, offset, length, value) {
  buffer.write(value.slice(0, length), offset, 'utf8')
}

function writeOctal (buffer, offset, length, value) {
  buffer.write(value.toString(8).padStart(length - 1, '0') + '\0', offset, 'ascii')
}

/**
 * Build an uncompressed ustar archive.
 * @param {Array<{path: string, data?: string|Buffer, type?: string, mode?: number}>} entries
 * @returns {Buffer}
 */
export function makeTar (entries) {
  const blocks = []
  for (const entry of entries) {
    const data = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data ?? '', 'utf8')
    const header = Buffer.alloc(512, 0)
    writeString(header, 0, 100, entry.path)
    writeOctal(header, 100, 8, entry.mode ?? 0o644)
    writeOctal(header, 108, 8, 0)
    writeOctal(header, 116, 8, 0)
    writeOctal(header, 124, 12, data.length)
    writeOctal(header, 136, 12, 0)
    header.write('        ', 148, 'utf8')
    writeString(header, 156, 1, entry.type ?? '0')
    writeString(header, 257, 5, 'ustar')
    writeString(header, 263, 2, '00')
    let sum = 0
    for (const byte of header) sum += byte
    writeOctal(header, 148, 8, sum)
    blocks.push(header, data)
    const pad = (512 - (data.length % 512)) % 512
    if (pad > 0) blocks.push(Buffer.alloc(pad, 0))
  }
  blocks.push(Buffer.alloc(1024, 0))
  return Buffer.concat(blocks)
}

/** Build a gzipped tarball in npm layout (`package/...`). */
export function makeTarball (files) {
  const entries = Object.entries(files).map(([path, data]) => ({ path: `package/${path}`, data }))
  return gzipSync(makeTar(entries))
}

/** Shorthand for scanFiles input. */
export function textFiles (files) {
  return Object.entries(files).map(([path, text]) => ({ path, text }))
}
