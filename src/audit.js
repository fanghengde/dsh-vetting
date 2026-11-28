/** Audit orchestration: classify -> fetch or snapshot -> checks -> report. @module dsh-vetting/audit */

import { createHash } from 'node:crypto'
import { gunzipSync } from 'node:zlib'
import { AuditError, fetchPackument, fetchTarball, resolveRegistry, retargetTarball } from './registry.js'
import { fetchGitHubTarball, resolveCommit } from './github.js'
import { classifySpec, readDirectorySource } from './source.js'
import { walkTar } from './tar.js'
import { fileToken, isCodeFile } from './files.js'
import { collectHosts, dependencyFindings, buildScriptFindings, buildScriptsOf, hooksOf, hookFindings, manifestFindings, patchFindings, scanFiles, sortFindings } from './rules.js'
import { buildReport, emptyReport } from './report.js'
import { buildDiff } from './diff.js'

/** Hard ceilings, kept in one place so the report can name them. */
export const LIMITS = {
  tarballBytes: 40 * 1024 * 1024,
  unpackedBytes: 96 * 1024 * 1024,
  fileBytes: 2 * 1024 * 1024,
  entries: 2000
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
 * cached copy, and expired entries are dropped on read. Local snapshots are never
 * cached: they change on disk, so a stale answer would be a wrong answer.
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

/** Works for both archive entries (`data`) and snapshot entries (`text`). */
function textOf (file) {
  if (typeof file.text === 'string') return file.text
  return file.data === undefined ? '' : file.data.toString('utf8')
}

function patchTextOf (files) {
  const patch = files.find(file => file.path === 'cordis.patch.yml' || file.path === 'cordis.patch.yaml')
  return patch === undefined ? '' : textOf(patch)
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

function parseManifest (file) {
  const text = textOf(file)
  if (text === '') throw new AuditError('invalid-package', 'package.json is too large to read')
  let pkg
  try {
    pkg = JSON.parse(text)
  } catch (error) {
    throw new AuditError('invalid-package', `package.json is not valid JSON: ${error instanceof Error ? error.message : String(error)}`)
  }
  if (pkg === null || typeof pkg !== 'object') throw new AuditError('invalid-package', 'package.json is not an object')
  return pkg
}

/** Everything that is read straight off the package manifest. */
function fillManifestProvenance (report, pkg) {
  report.provenance.name = asString(pkg.name)
  report.provenance.version = asString(pkg.version)
  report.provenance.repository = repositoryOf(pkg.repository)
  report.provenance.license = licenceOf(pkg.license)
  report.provenance.dependencies = Object.keys(pkg.dependencies ?? {}).length
  report.provenance.peerDependencies = Object.keys(pkg.peerDependencies ?? {}).length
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
 * The checks shared by every source: hooks, dsh manifest, patch layer, code scan.
 * @param {object} report - mutated in place.
 */
function applyPackageChecks (report, { pkg, textFiles, seenPaths, patchText }) {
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
  report.scan.filesScanned = textFiles.length
  report.scan.bytesScanned = textFiles.reduce((sum, file) => sum + Buffer.byteLength(file.text), 0)
}

/** Gunzip a tarball held in memory, naming which ceiling was hit. */
function unpackTar (compressed) {
  try {
    return gunzipSync(compressed, { maxOutputLength: LIMITS.unpackedBytes })
  } catch (error) {
    if (error instanceof Error && /maxOutputLength|buffer/i.test(error.message)) {
      throw new AuditError('too-large', `unpacked tarball exceeds ${LIMITS.unpackedBytes} bytes`)
    }
    throw new AuditError('invalid-package', `tarball is not valid gzip: ${error instanceof Error ? error.message : String(error)}`)
  }
}

/**
 * Copy an archive's collected tokens into the version-diff index, keeping the same
 * subset the directory side keeps: the first `LIMITS.entries` paths in path order.
 * Exportable so tests apply the same rule instead of re-deriving it.
 * @param {Map<string, string>} collected - every entry seen during the walk.
 * @param {Map<string, string>} index - destination.
 * @returns {number} how many entries were dropped by the cap.
 */
export function fillArchiveIndex (collected, index) {
  const paths = [...collected.keys()].sort()
  const kept = paths.slice(0, LIMITS.entries)
  for (const path of kept) index.set(path, collected.get(path))
  return paths.length - kept.length
}

/**
 * Read a tar archive, fill the payload/scan fields and run every check.
 * @param {object} report - mutated in place.
 * @param {Buffer} tar - uncompressed tar bytes.
 * @param {{strip?: string, index?: Map<string, string>}} [options] - extra leading segment to remove (GitHub archives),
 *   and an optional file index (`path -> sha256:…`) used by version diffs.
 */
function inspectArchive (report, tar, options = {}) {
  const seenPaths = new Set()
  const index = options.index
  const collected = index === undefined ? undefined : new Map()
  const archive = walkTar(tar, {
    maxBytes: LIMITS.unpackedBytes,
    maxEntries: LIMITS.entries,
    strip: options.strip ?? '',
    onEntry: (path, size, data) => {
      seenPaths.add(path)
      if (collected !== undefined) collected.set(path, fileToken(data, size))
    },
    want: (path, size) => path === 'package.json' || (isCodeFile(path) && size <= LIMITS.fileBytes)
  })
  if (collected !== undefined) {
    const dropped = fillArchiveIndex(collected, index)
    if (dropped > 0) report.limits.push(`diff-index-capped: ${LIMITS.entries} of ${collected.size} files`)
  }
  const textFiles = archive.files.map(file => ({ path: file.path, text: file.data.toString('utf8') }))

  report.payload.files = archive.entries
  report.payload.bytes = archive.totalBytes
  report.scan.filesSkipped = archive.skipped
  if (archive.truncated) report.limits.push(archive.error === '' ? 'archive-truncated' : archive.error)

  const manifestFile = archive.files.find(file => file.path === 'package.json')
  if (manifestFile === undefined) throw new AuditError('invalid-package', 'archive has no root package.json')
  const pkg = parseManifest(manifestFile)
  fillManifestProvenance(report, pkg)
  applyPackageChecks(report, { pkg, textFiles, seenPaths, patchText: patchTextOf(archive.files) })
  return pkg
}

function fail (report, error) {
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

/**
 * Audit a directory in place: the same checks as a tarball, with a snapshot
 * fingerprint standing in for the registry digest.
 * @param {string} spec - the spec as the caller typed it.
 * @param {{path: string}} plan
 */
function auditDirectory (spec, plan, options = {}) {
  const report = emptyReport(spec)
  try {
    const source = readDirectorySource(plan.path)
    if (options.index !== undefined) {
      for (const file of source.files) options.index.set(file.path, file.token)
    }
    report.source = {
      kind: 'directory',
      path: source.root,
      fingerprint: source.fingerprint,
      files: source.filesCount,
      bytes: source.bytes
    }
    report.limits.push('integrity-unverified: local directory has no registry digest (compare source.fingerprint instead)')
    report.limits.push(...source.limits)
    report.payload.files = source.filesCount
    report.payload.bytes = source.bytes
    report.scan.filesSkipped = source.skipped

    const manifestFile = source.files.find(file => file.path === 'package.json')
    if (manifestFile === undefined) throw new AuditError('invalid-package', `${source.root} has no package.json at its root`)
    const pkg = parseManifest(manifestFile)
    fillManifestProvenance(report, pkg)
    report.provenance.maintainers = maintainersOf({}, pkg)

    const textFiles = source.files
      .filter(file => typeof file.text === 'string')
      .map(file => ({ path: file.path, text: file.text }))
    const seenPaths = new Set(source.files.map(file => file.path))
    applyPackageChecks(report, { pkg, textFiles, seenPaths, patchText: patchTextOf(source.files) })
    report.ok = true
  } catch (error) {
    fail(report, error)
  }
  return buildReport(report)
}

/** Audit one published registry spec. */
async function auditRegistry (spec, plan, options) {
  const report = emptyReport(spec)
  const index = options.index
  let cacheKey = ''
  try {
    const registry = resolveRegistry(options.registry)
    const packument = await cachedPackument(plan.name, registry, options.signal)
    const { version, manifest } = selectVersion(packument, plan.version, plan.name)
    const integrity = asString(manifest.dist?.integrity)
    cacheKey = `${registry}|${plan.name}@${version}|${integrity}`
    if (index === undefined) {
      const cached = cacheRead(reportCache, cacheKey, Date.now())
      if (cached !== undefined) {
        const hit = structuredClone(cached)
        hit.spec = spec
        hit.scan.cached = true
        return hit
      }
    }
    if (packument.__abbreviated === true) {
      report.limits.push('packument-too-large: maintainers/published unavailable (abbreviated metadata)')
    }

    report.source = { kind: 'registry', path: registry, fingerprint: '', files: 0, bytes: 0 }
    report.provenance.name = plan.name
    report.provenance.version = version
    report.provenance.integrity = integrity
    report.provenance.maintainers = maintainersOf(packument, manifest)
    report.provenance.published = publishedOf(packument, version)
    report.provenance.repository = repositoryOf(manifest.repository)
    report.provenance.license = licenceOf(manifest.license)
    report.provenance.dependencies = Object.keys(manifest.dependencies ?? {}).length
    report.provenance.peerDependencies = Object.keys(manifest.peerDependencies ?? {}).length

    const tarballUrl = asString(manifest.dist?.tarball)
    if (tarballUrl === '') throw new AuditError('invalid-package', `${plan.name}@${version} declares no dist.tarball`)

    const compressed = await fetchTarball(retargetTarball(tarballUrl, registry), {
      signal: options.signal,
      maxBytes: LIMITS.tarballBytes,
      name: `${plan.name}@${version}`
    })
    if (integrity !== '') {
      const mismatch = integrityProblem(compressed, integrity)
      if (mismatch === 'unsupported') report.limits.push('integrity-unverified: unsupported dist.integrity format')
      else if (mismatch !== '') throw new AuditError('integrity-mismatch', `${plan.name}@${version} tarball ${mismatch}`)
    }

    const pkg = inspectArchive(report, unpackTar(compressed), { index })
    report.provenance.maintainers = maintainersOf(packument, pkg)
    report.ok = true
  } catch (error) {
    fail(report, error)
  }
  const finished = buildReport(report)
  if (finished.ok && cacheKey !== '' && index === undefined) {
    cacheWrite(reportCache, cacheKey, structuredClone(finished), CACHE.reports, Date.now())
  }
  return finished
}

/**
 * Audit a GitHub repository at one commit: resolve the ref, download the
 * codeload archive, then run the same checks as any other tarball.
 * @param {string} spec
 * @param {{user: string, repo: string, ref: string}} plan
 */
async function auditGithub (spec, plan, options) {
  const report = emptyReport(spec)
  try {
    const label = `${plan.user}/${plan.repo}`
    const sha = await resolveCommit(plan.user, plan.repo, plan.ref, options.signal)
    const compressed = await fetchGitHubTarball(plan.user, plan.repo, sha, {
      signal: options.signal,
      maxBytes: LIMITS.tarballBytes
    })
    report.source = {
      kind: 'github',
      path: `${label}#${sha}`,
      fingerprint: `sha256:${createHash('sha256').update(compressed).digest('hex')}`,
      files: 0,
      bytes: compressed.length
    }
    report.limits.push(`non-registry-source: github commit ${sha}; fingerprint is the sha256 of the downloaded archive`)
    const pkg = inspectArchive(report, unpackTar(compressed), { strip: `${plan.repo}-${sha}/`, index: options.index })
    report.source.files = report.payload.files
    report.provenance.repository = `https://github.com/${label}`
    report.provenance.maintainers = maintainersOf({}, pkg)
    report.ok = true
  } catch (error) {
    fail(report, error)
  }
  return buildReport(report)
}

/**
 * Audit one spec and keep the file index, so a comparison can tell added,
 * removed and modified files apart.
 * @param {string} spec
 * @param {{registry?: string, signal?: AbortSignal}} [options]
 * @returns {Promise<{report: object, index: Map<string, string>}>}
 */
async function auditSource (spec, options = {}) {
  const index = new Map()
  let report
  try {
    const plan = classifySpec(spec)
    if (plan.kind === 'directory') report = auditDirectory(spec, plan, { index })
    else if (plan.kind === 'github') report = await auditGithub(spec, plan, { ...options, index })
    else report = await auditRegistry(spec, { name: plan.name, version: plan.version }, { ...options, index })
  } catch (error) {
    report = emptyReport(spec)
    fail(report, error)
    report = buildReport(report)
  }
  return { report, index }
}

/**
 * Audit one spec: a published registry package, a local directory or a GitHub repository.
 * @param {string} spec - `name`, `name@version`, `@scope/name[@version]`, `file:./dir`, `link:../dir`, a path, or `github:user/repo[#ref]`.
 * @param {{registry?: string, signal?: AbortSignal}} [options]
 * @returns {Promise<object>} the fixed-shape report.
 */
export async function auditSpec (spec, options = {}) {
  return (await auditSource(spec, options)).report
}

/**
 * Audit `spec` and, when `compare` is given, also audit that other spec and diff
 * the two. Both sides share the same checks, so "new high finding" means a real
 * new hit rather than a different scanner.
 * @param {string} spec - the newer side.
 * @param {{compare?: string, registry?: string, signal?: AbortSignal}} [options]
 * @returns {Promise<object>} the newer report, with `diff` filled when both audits completed.
 */
export async function auditWithCompare (spec, options = {}) {
  const compare = typeof options.compare === 'string' && options.compare.trim() !== '' ? options.compare.trim() : ''
  const newer = await auditSource(spec, options)
  if (compare === '') return newer.report
  const older = await auditSource(compare, options)
  if (older.report.ok && newer.report.ok) newer.report.diff = buildDiff(older, newer)
  else newer.report.limits.push(`compare-skipped: ${compare} audit did not complete`)
  return newer.report
}
