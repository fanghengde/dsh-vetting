/** GitHub sources: resolve a ref to a commit, then stream the codeload tarball. @module dsh-vetting/github */

import { AuditError, requestBytes } from './registry.js'

export const GITHUB_API = 'https://api.github.com'
export const CODELOAD = 'https://codeload.github.com'

const SPEC_PATTERN = /^github:([^/\s#]+)\/([^/\s#]+)(?:#(.+))?$/i
const SHA_PATTERN = /^[0-9a-f]{40}$/

/**
 * Split `github:user/repo`, `github:user/repo#ref`.
 * @returns {{user: string, repo: string, ref: string}}
 */
export function parseGitHubSpec (value) {
  const text = typeof value === 'string' ? value.trim() : ''
  const match = SPEC_PATTERN.exec(text)
  if (match === null) {
    throw new AuditError('invalid-spec', `cannot parse "${text}" as github:user/repo[#ref]`)
  }
  return { user: match[1], repo: match[2].replace(/\.git$/i, ''), ref: match[3] === undefined ? '' : match[3] }
}

/** The commit API URL used to turn a branch, tag or short sha into a full sha. */
export function commitApiUrl (user, repo, ref) {
  const target = ref === '' ? 'HEAD' : encodeURIComponent(ref)
  return `${GITHUB_API}/repos/${encodeURIComponent(user)}/${encodeURIComponent(repo)}/commits/${target}`
}

/** The codeload URL for one commit — the archive GitHub would serve for that exact tree. */
export function codeloadUrl (user, repo, sha) {
  return `${CODELOAD}/${encodeURIComponent(user)}/${encodeURIComponent(repo)}/tar.gz/${sha}`
}

/**
 * Resolve `ref` (branch, tag, short sha or empty for HEAD) to a full commit sha.
 * @returns {Promise<string>}
 */
export async function resolveCommit (user, repo, ref, signal) {
  if (SHA_PATTERN.test(ref)) return ref
  const label = `${user}/${repo}${ref === '' ? '' : `#${ref}`}`
  const body = await requestBytes(commitApiUrl(user, repo, ref), {
    signal,
    timeoutMs: 20_000,
    maxBytes: 8 * 1024,
    headers: { accept: 'application/vnd.github.sha' },
    notFoundStatuses: [404, 422],
    notFoundLabel: `repository ${label}`
  })
  const sha = body.toString('utf8').trim()
  if (!SHA_PATTERN.test(sha)) {
    throw new AuditError('network', `cannot resolve ${label} to a commit sha`)
  }
  return sha
}

/** Download the tarball for one commit. */
export async function fetchGitHubTarball (user, repo, sha, options) {
  return await requestBytes(codeloadUrl(user, repo, sha), {
    signal: options.signal,
    timeoutMs: 120_000,
    maxBytes: options.maxBytes,
    headers: { accept: 'application/x-gzip' },
    notFoundStatuses: [404],
    notFoundLabel: `${user}/${repo}@${sha}`
  })
}
