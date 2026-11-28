/** Audit orchestration: resolve -> download -> unpack in memory -> rules -> report. @module dsh-vetting/audit */

import { createHash } from 'node:crypto'
import { gunzipSync } from 'node:zlib'
import { AuditError, fetchPackument, fetchTarball, parseSpec, resolveRegistry, retargetTarball } from './registry.js'
import { walkTar } from './tar.js'
import { collectHosts, dependencyFindings, buildScriptFindings, buildScriptsOf, hooksOf, hookFindings, manifestFindings, patchFindings, scanFiles, sortFindings } from './rules.js'
import { buildReport, emptyReport } from './report.js'

/** Hard ceilings, kept in one place so the report can name them. */
export const LIMITS = {
  tarballBytes: 40 * 1024 * 1024,
  unpackedBytes: 96 * 1024 * 1024,
  fileBytes: 2 * 1024 * 1024,
  entries: 2000
}

const TEXT_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.json', '.yml', '.yaml'])

function extensionOf (path) {
  const dot = path.lastIndexOf('.')
  return dot < 0 ? '' : path.slice(dot).toLowerCase()
}

/** Text files worth scanning: known extension, inside the per-file cap. */
function isTextFile (path) {
  return TEXT_EXTENSIONS.has(extensionOf(path))
}

function asString (value) {
  return typeof value === 'string' ? value : ''
}

function licenceOf (value) {
  if (typeof value === 'string') return value
  if (value !== null && typeof value === 'object' && typeof value.type === 'string') return value.type
  return ''
}

function repositoryOf (value) {
  const url = typeof value === 'string' ? value : asString(value?.url)
  return url.replace(/^git\+/, '').replace(/\.git$/, '')
}

function maintainersOf (packument, manifest) {
  const list = Array.isArray(packument.maintainers) && packument.maintainers.length > 0
    ? packument.maintainers
    : (Array.isArray(manifest.maintainers) ? manifest.maintainers : [])
  const names = []
  for (const entry of list) {
    const label = typeof entry === 'string' ? entry : asString(entry?.name)
    if (label !== '' && !names.includes(label)) names.push(label)
  }
  return names
}

function publishedOf (packument, version) {
  const stamp = asString(packument.time?.[version])
  return stamp === '' ? '' : stamp
}

/**
 * In-memory caches so a repeated audit does not re-download megabytes of tarball
 * or a 46 MB packument. Entries are keyed by content identity, never mutate the
 * cached copy, and expired entries are dropped on read.
 */
export const CACHE = {
  ttlMs: 5 * 60 * 1000,
  packuments: 8,
  reports: 20
}

const packumentCache = new Map()
const reportCache = new Map()

function cacheRead (store, key, now) {
  const entry = store.get(key)
  if (entry === undefined) return undefined
  if (now - entry.at > CACHE.ttlMs) {
    store.delete(key)
    return undefined
  }
  store.delete(key)
  store.set(key, entry)
  return entry.value
}

function cacheWrite (store, key, value, limit, now) {
  store.set(key, { at: now, value })
  while (store.size > limit) store.delete(store.keys().next().value)
}

/** Drop every cached entry; tests and long-lived hosts can call this. */
export function clearCache () {
  packumentCache.clear()
  reportCache.clear()
}

async function cachedPackument (name, registry, signal) {
  const key = `${registry}|${name}`
  const hit = cacheRead(packumentCache, key, Date.now())
  if (hit !== undefined) return hit
  const doc = await fetchPackument(name, registry, signal)
  cacheWrite(packumentCache, key, doc, CACHE.packuments, Date.now())
  return doc
}

/**
 * Compare downloaded bytes with the digest the registry published, so the
 * audited tarball is provably the one npm would install.
 * @returns {string} empty when verified or unsupported, else a mismatch description.
 */
export function integrityProblem (buffer, integrity) {
  const match = /^(sha512|sha256|sha1)-([A-Za-z0-9+/=]+)$/.exec(integrity.trim())
  if (match === null) return 'unsupported'
  const [, algorithm, expected] = match
  const actual = createHash(algorithm).update(buffer).digest('base64')
  return actual === expected ? '' : `expected ${integrity}, got ${algorithm}-${actual}`
}

function patchTextOf (files) {
  const patch = files.find(file => file.path === 'cordis.patch.yml' || file.path === 'cordis.patch.yaml')
  return patch === undefined ? '' : patch.data.toString('utf8')
}

function patchRowsOf (text) {
  const rows = []
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim()
    if (line === '' || line.startsWith('#')) continue
    rows.push(line.slice(0, 120))
    if (rows.length >= 25) break
  }
  return rows
}

/** Pull the version document, or fail with `not-found`. */
function selectVersion (packument, requested, name) {
  const versions = packument.versions !== null && typeof packument.versions === 'object' ? packument.versions : {}
  const latest = asString(packument['dist-tags']?.latest)
  const version = requested ?? (latest === '' ? Object.keys(versions).at(-1) : latest)
  if (typeof version !== 'string' || version === '') {
    throw new AuditError('not-found', `${name} publishes no versions`)
  }
  const manifest = versions[version]
  if (manifest === null || typeof manifest !== 'object') {
    throw new AuditError('not-found', `${name}@${version} is not published${latest === '' ? '' : ` (latest ${latest})`}`)
  }
  return { version, manifest }
}

/**
 * Audit one registry spec.
 * @param {string} spec - `name`, `name@version`, `@scope/name` or `@scope/name@version`.
 * @param {{registry?: string, signal?: AbortSignal}} [options]
 * @returns {Promise<object>} the fixed-shape report.
 */
export async function auditSpec (spec, options = {}) {
  const report = emptyReport(spec)
  let cacheKey = ''
  try {
    const parsed = parseSpec(spec)
    const registry = resolveRegistry(options.registry)
    const packument = await cachedPackument(parsed.name, registry, options.signal)
    const { version, manifest } = selectVersion(packument, parsed.version, parsed.name)
    const integrity = asString(manifest.dist?.integrity)
    cacheKey = `${registry}|${parsed.name}@${version}|${integrity}`
    const cached = cacheRead(reportCache, cacheKey, Date.now())
    if (cached !== undefined) {
      const hit = structuredClone(cached)
      hit.spec = spec
      hit.scan.cached = true
      return hit
    }
    if (packument.__abbreviated === true) {
      report.limits.push('packument-too-large: maintainers/published unavailable (abbreviated metadata)')
    }

    report.provenance.name = parsed.name
    report.provenance.version = version
    report.provenance.integrity = integrity
    report.provenance.maintainers = maintainersOf(packument, manifest)
    report.provenance.published = publishedOf(packument, version)
    report.provenance.repository = repositoryOf(manifest.repository)
    report.provenance.license = licenceOf(manifest.license)
    report.provenance.dependencies = Object.keys(manifest.dependencies ?? {}).length
    report.provenance.peerDependencies = Object.keys(manifest.peerDependencies ?? {}).length

    const tarballUrl = asString(manifest.dist?.tarball)
    if (tarballUrl === '') throw new AuditError('invalid-package', `${parsed.name}@${version} declares no dist.tarball`)

    const compressed = await fetchTarball(retargetTarball(tarballUrl, registry), {
      signal: options.signal,
      maxBytes: LIMITS.tarballBytes,
      name: `${parsed.name}@${version}`
    })
    if (integrity !== '') {
      const mismatch = integrityProblem(compressed, integrity)
      if (mismatch === 'unsupported') report.limits.push('integrity-unverified: unsupported dist.integrity format')
      else if (mismatch !== '') throw new AuditError('integrity-mismatch', `${parsed.name}@${version} tarball ${mismatch}`)
    }

    let tar
    try {
      tar = gunzipSync(compressed, { maxOutputLength: LIMITS.unpackedBytes })
    } catch (error) {
      if (error instanceof Error && /maxOutputLength|buffer/i.test(error.message)) {
        throw new AuditError('too-large', `unpacked tarball exceeds ${LIMITS.unpackedBytes} bytes`)
      }
      throw new AuditError('invalid-package', `tarball is not valid gzip: ${error instanceof Error ? error.message : String(error)}`)
    }

    const seenPaths = new Set()
    const archive = walkTar(tar, {
      maxBytes: LIMITS.unpackedBytes,
      maxEntries: LIMITS.entries,
      onEntry: path => seenPaths.add(path),
      want: (path, size) => path === 'package.json' || (isTextFile(path) && size <= LIMITS.fileBytes)
    })
    const textFiles = archive.files.map(file => ({ path: file.path, text: file.data.toString('utf8') }))
    const patchText = patchTextOf(archive.files)

    report.payload.files = archive.entries
    report.payload.bytes = archive.totalBytes
    report.scan.filesScanned = textFiles.length
    report.scan.filesSkipped = archive.skipped
    report.scan.bytesScanned = textFiles.reduce((sum, file) => sum + Buffer.byteLength(file.text), 0)
    if (archive.truncated) report.limits.push(archive.error === '' ? 'archive-truncated' : archive.error)

    const manifestFile = archive.files.find(file => file.path === 'package.json')
    if (manifestFile === undefined) throw new AuditError('invalid-package', 'tarball has no root package.json')
    let pkg
    try {
      pkg = JSON.parse(manifestFile.data.toString('utf8'))
    } catch (error) {
      throw new AuditError('invalid-package', `package.json is not valid JSON: ${error instanceof Error ? error.message : String(error)}`)
    }
    if (pkg === null || typeof pkg !== 'object') throw new AuditError('invalid-package', 'package.json is not an object')
    report.provenance.dependencies = Object.keys(pkg.dependencies ?? {}).length
    report.provenance.peerDependencies = Object.keys(pkg.peerDependencies ?? {}).length

    const hooks = hooksOf(pkg)
    report.hooks = hooks
    const buildScripts = buildScriptsOf(pkg)
    const dsh = pkg.dsh !== null && typeof pkg.dsh === 'object' ? pkg.dsh : null
    if (dsh !== null) {
      report.manifest.bundle = dsh.bundle === undefined ? 'false' : 'true'
      const inject = Array.isArray(dsh.client?.inject) ? dsh.client.inject.filter(entry => typeof entry === 'string') : []
      report.manifest.clientInject = inject
      report.manifest.patch = JSON.stringify(dsh).slice(0, 400)
    }
    report.manifest.patchRows = patchRowsOf(patchText)

    report.findings = sortFindings([
      ...hookFindings(hooks),
      ...buildScriptFindings(buildScripts),
      ...patchFindings(patchText),
      ...manifestFindings(pkg, seenPaths),
      ...dependencyFindings(pkg),
      ...scanFiles(textFiles)
    ])
    report.hosts = collectHosts(textFiles)
    report.ok = true
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') throw error
    report.ok = false
    if (error instanceof AuditError) {
      report.problem = error.code
      report.reason = error.message
    } else {
      report.problem = 'unknown'
      report.reason = error instanceof Error ? error.message : String(error)
    }
  }
  const finished = buildReport(report)
  if (finished.ok && cacheKey !== '') cacheWrite(reportCache, cacheKey, structuredClone(finished), CACHE.reports, Date.now())
  return finished
}
