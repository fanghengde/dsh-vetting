/** Spec classification and local directory snapshots. Local files only, never the network. @module dsh-vetting/source */

import { createHash } from 'node:crypto'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'

import { AuditError, parseSpec } from './registry.js'
import { parseGitHubSpec } from './github.js'

/**
 * Ceilings for a local snapshot. They mirror the tarball limits so a directory
 * audit cannot walk a build tree with gigabytes of vendored code.
 */
export const LOCAL_LIMITS = {
  files: 2000,
  bytes: 96 * 1024 * 1024,
  fileBytes: 2 * 1024 * 1024
}

/** Directories that are never part of the shipped package. */
export const SKIP_DIRECTORIES = new Set(['node_modules', '.git', '.hg', '.svn', '.tmp', '.cache'])

const TEXT_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.json', '.yml', '.yaml'])
const DIRECTORY_PREFIX = /^(?:file|link):/i

function extensionOf (filePath) {
  const dot = filePath.lastIndexOf('.')
  return dot < 0 ? '' : filePath.slice(dot).toLowerCase()
}

/** Windows drive, UNC, POSIX root, `~`, `./`, `../`, or any path separator. */
function looksLikePath (text) {
  return /^[A-Za-z]:[\\/]/.test(text) ||
    /^[\\/]/.test(text) ||
    /^~[\\/]/.test(text) ||
    /^\.{1,2}(?:[\\/]|$)/.test(text) ||
    text.includes('/') ||
    text.includes('\\')
}

/**
 * Decide what kind of thing `value` points at.
 * Registry packages, local directories and GitHub repositories are audited in
 * place; anything that would need a git client or a remote tarball URL is
 * still refused, with a message that says what to do instead.
 * @returns {{kind: 'registry', name: string, version?: string} | {kind: 'directory', path: string} | {kind: 'github', user: string, repo: string, ref: string}}
 */
export function classifySpec (value) {
  const text = typeof value === 'string' ? value.trim() : ''
  if (text === '') throw new AuditError('invalid-spec', 'spec is empty')
  if (/^github:/i.test(text)) {
    return { kind: 'github', ...parseGitHubSpec(text) }
  }
  if (/^(?:git\+|git:|ssh:)/i.test(text)) {
    throw new AuditError('unsupported-spec', 'git and ssh sources are not supported; clone the repository and audit the directory instead')
  }
  if (/^https?:/i.test(text)) {
    throw new AuditError('unsupported-spec', 'tarball URLs are not supported; extract the tarball and audit the directory instead')
  }
  if (DIRECTORY_PREFIX.test(text)) {
    return { kind: 'directory', path: text.replace(DIRECTORY_PREFIX, '') }
  }
  if (looksLikePath(text) && !/^@[^/@]+\//.test(text)) {
    return { kind: 'directory', path: text }
  }
  return { kind: 'registry', ...parseSpec(text) }
}

/** One stable digest over every kept file, so two snapshots can be compared. */
export function fingerprintOf (records) {
  const lines = records.map(record => `${record.path}\t${record.size}\t${record.hash}`).sort()
  const digest = createHash('sha256').update(`dsh-vetting/snapshot/1\n${lines.join('\n')}\n`).digest('hex')
  return `sha256:${digest}`
}

function toArchivePath (relative) {
  return relative.split(path.sep).join('/')
}

/**
 * Snapshot a directory as the list of files a package would ship.
 * Follows no symlinks and skips `node_modules`-style trees, so the snapshot
 * describes authored files rather than machine-specific state.
 * @param {string} rootPath
 * @returns {{kind: 'directory', root: string, files: Array<{path: string, size: number, hash: string, text?: string}>, fingerprint: string, filesCount: number, bytes: number, skipped: number, limits: string[]}}
 */
export function readDirectorySource (rootPath) {
  const root = path.resolve(rootPath)
  let info
  try {
    info = statSync(root)
  } catch {
    throw new AuditError('not-found', `local path ${root} does not exist`)
  }
  if (!info.isDirectory()) throw new AuditError('invalid-package', `local path ${root} is not a directory`)

  const limits = []
  const files = []
  let bytes = 0
  let skipped = 0
  let symlinks = 0
  let truncated = false

  const walk = relative => {
    if (truncated) return
    let entries
    try {
      entries = readdirSync(path.join(root, relative), { withFileTypes: true })
    } catch (error) {
      throw new AuditError('invalid-package', `cannot read ${relative === '' ? '.' : relative}: ${error instanceof Error ? error.message : String(error)}`)
    }
    entries.sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0))
    for (const entry of entries) {
      if (truncated) return
      const next = relative === '' ? entry.name : `${relative}${path.sep}${entry.name}`
      if (entry.isSymbolicLink()) {
        symlinks += 1
        skipped += 1
        continue
      }
      if (entry.isDirectory()) {
        if (SKIP_DIRECTORIES.has(entry.name)) continue
        walk(next)
        continue
      }
      if (!entry.isFile()) {
        skipped += 1
        continue
      }
      if (files.length >= LOCAL_LIMITS.files) {
        truncated = true
        limits.push(`local-truncated: stopped at ${LOCAL_LIMITS.files} files`)
        return
      }
      let data
      try {
        data = readFileSync(path.join(root, next))
      } catch {
        skipped += 1
        continue
      }
      if (bytes + data.length > LOCAL_LIMITS.bytes) {
        truncated = true
        limits.push(`local-truncated: stopped at ${LOCAL_LIMITS.bytes} bytes`)
        return
      }
      bytes += data.length
      const archivePath = toArchivePath(next)
      files.push({
        path: archivePath,
        size: data.length,
        hash: createHash('sha256').update(data).digest('hex'),
        text: TEXT_EXTENSIONS.has(extensionOf(archivePath)) && data.length <= LOCAL_LIMITS.fileBytes
          ? data.toString('utf8')
          : undefined
      })
    }
  }

  walk('')
  if (symlinks > 0) limits.push(`local-symlinks-skipped: ${symlinks}`)
  if (files.length === 0) throw new AuditError('invalid-package', `${root} contains no files`)
  return {
    kind: 'directory',
    root,
    files,
    fingerprint: fingerprintOf(files),
    filesCount: files.length,
    bytes,
    skipped,
    limits
  }
}
