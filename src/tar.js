/** Minimal ustar / pax / GNU tar reader. Reads from a Buffer, never touches the disk. @module dsh-vetting/tar */

const BLOCK = 512

/** Decode a NUL-terminated ASCII field. */
function readString (buffer, start, end) {
  let stop = start
  while (stop < end && buffer[stop] !== 0) stop++
  return buffer.toString('utf8', start, stop)
}

/** Decode an octal (or base-256) numeric header field. */
function readNumeric (buffer, start, length) {
  if (buffer[start] & 0x80) {
    let value = 0
    for (let index = start + 1; index < start + length; index++) value = value * 256 + buffer[index]
    return value
  }
  const text = readString(buffer, start, start + length).trim()
  if (text === '') return 0
  const value = Number.parseInt(text, 8)
  return Number.isFinite(value) && value >= 0 ? value : 0
}

/** Parse a pax extended header payload into its path/size records. */
function parsePax (text) {
  const records = {}
  let offset = 0
  while (offset < text.length) {
    const space = text.indexOf(' ', offset)
    if (space < 0) break
    const length = Number.parseInt(text.slice(offset, space), 10)
    if (!Number.isFinite(length) || length <= 0) break
    const record = text.slice(space + 1, offset + length)
    const equals = record.indexOf('=')
    if (equals > 0) records[record.slice(0, equals)] = record.slice(equals + 1).replace(/\n$/, '')
    offset += length
  }
  return records
}

/** Whether one 512-byte block is entirely zero (the archive trailer). */
function isZeroBlock (buffer, offset) {
  for (let index = offset; index < offset + BLOCK; index++) {
    if (buffer[index] !== 0) return false
  }
  return true
}

/**
 * Walk a tar archive held in memory.
 * @param {Buffer} buffer - uncompressed tar bytes.
 * @param {object} options
 * @param {number} [options.maxBytes] - total uncompressed byte ceiling.
 * @param {(path: string, size: number) => boolean} [options.want] - keep this entry's bytes.
 * @param {(path: string, size: number, data: Buffer) => void} [options.onEntry] - observe every regular file, with its bytes.
 * @param {string} [options.strip] - extra leading path segment to remove (e.g. `repo-sha/`).
 * @param {number} [options.maxEntries] - ceiling on kept entries.
 * @returns {{entries:number,totalBytes:number,files:Array<{path:string,size:number,data:Buffer}>,skipped:number,truncated:boolean,error:string}}
 */
export function walkTar (buffer, options = {}) {
  const maxBytes = options.maxBytes ?? Number.POSITIVE_INFINITY
  const maxEntries = options.maxEntries ?? Number.POSITIVE_INFINITY
  const strip = typeof options.strip === 'string' ? options.strip : ''
  const want = options.want ?? (() => false)
  const onEntry = options.onEntry ?? (() => {})
  const result = { entries: 0, totalBytes: 0, files: [], skipped: 0, truncated: false, error: '' }
  let offset = 0
  let pax = {}
  let longName = ''

  while (offset + BLOCK <= buffer.length) {
    if (isZeroBlock(buffer, offset)) break
    const typeflag = String.fromCharCode(buffer[offset + 156] || 0x30)
    const magic = buffer.toString('latin1', offset + 257, offset + 263)
    const headerName = readString(buffer, offset, offset + 100)
    const prefix = magic.startsWith('ustar') ? readString(buffer, offset + 345, offset + 500) : ''
    const size = pax.size !== undefined ? Number.parseInt(pax.size, 10) : readNumeric(buffer, offset + 124, 12)
    const dataStart = offset + BLOCK
    const dataEnd = dataStart + (Number.isFinite(size) && size > 0 ? size : 0)

    if (!Number.isFinite(size) || size < 0 || dataEnd > buffer.length) {
      result.truncated = true
      result.error = 'tar entry is truncated'
      break
    }

    offset = dataStart + Math.ceil(size / BLOCK) * BLOCK
    result.totalBytes += size
    if (result.totalBytes > maxBytes) {
      result.truncated = true
      result.error = 'archive exceeds the uncompressed size limit'
      break
    }

    const data = buffer.subarray(dataStart, dataEnd)

    if (typeflag === 'x') {
      pax = parsePax(data.toString('utf8'))
      continue
    }
    if (typeflag === 'L') {
      longName = data.toString('utf8').replace(/\0+$/, '')
      continue
    }
    if (typeflag === 'g') continue

    let path = pax.path ?? (prefix === '' ? headerName : `${prefix}/${headerName}`)
    if (longName !== '') path = longName
    pax = {}
    longName = ''

    if (path.startsWith('./')) path = path.slice(2)
    if (path.startsWith('package/')) path = path.slice('package/'.length)
    if (strip !== '' && path.startsWith(strip)) path = path.slice(strip.length)

    if (typeflag === '5' || path === '' || path.endsWith('/')) continue
    if (typeflag !== '0' && typeflag !== '7') continue

    result.entries++
    onEntry(path, size, data)
    if (want(path, size)) {
      if (result.files.length >= maxEntries) {
        result.truncated = true
        result.error = 'archive exceeds the kept-file limit'
        break
      }
      result.files.push({ path, size, data })
    } else {
      result.skipped++
    }
  }

  return result
}
