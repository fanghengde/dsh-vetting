/** Registry spec parsing, packument lookup and tarball download. Network I/O only, no disk. @module dsh-vetting/registry */

import { readFileSync } from 'node:fs'

/** A failure that becomes a report `problem` instead of a thrown tool error. */
export class AuditError extends Error {
  constructor (code, message) {
    super(message)
    this.name = 'AuditError'
    this.code = code
  }
}

const MANIFEST = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))

export const DEFAULT_REGISTRY = 'https://registry.npmjs.org'
export const USER_AGENT = `${MANIFEST.name}/${MANIFEST.version} (+dsh bundle)`

const UNSUPPORTED_SPEC = /^(?:file:|git\+|git:|github:|workspace:|https?:|ssh:|\.{1,2}[\\/]|[A-Za-z]:[\\/]|~[\\/]|\/)/
const SPEC_PATTERN = /^((?:@[^/@]+\/)?[^@/]+)(?:@(.+))?$/

/** Normalize a registry base URL. */
export function resolveRegistry (value) {
  const text = typeof value === 'string' && value.trim() !== '' ? value.trim() : DEFAULT_REGISTRY
  let url
  try {
    url = new URL(text)
  } catch {
    throw new AuditError('invalid-spec', `registry "${text}" is not a valid URL`)
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new AuditError('invalid-spec', `registry "${text}" must be an http(s) URL`)
  }
  return url.origin + url.pathname.replace(/\/+$/, '')
}

/**
 * Split `name`, `name@version`, `@scope/name` or `@scope/name@version`.
 * Rejects local paths, git URLs and other non-registry specs with `unsupported-spec`.
 */
export function parseSpec (value) {
  const text = typeof value === 'string' ? value.trim() : ''
  if (text === '') throw new AuditError('invalid-spec', 'spec is empty')
  if (UNSUPPORTED_SPEC.test(text)) {
    throw new AuditError(
      'unsupported-spec',
      'only published registry packages can be audited; local paths, tarball URLs and git specs are not supported'
    )
  }
  const match = SPEC_PATTERN.exec(text)
  if (match === null) {
    throw new AuditError('invalid-spec', `cannot parse "${text}" as [@scope/]name[@version]`)
  }
  return { name: match[1], version: match[2] === undefined || match[2] === '' ? undefined : match[2] }
}

/** Read a response body, refusing anything over `maxBytes`. */
async function readBodyCapped (response, maxBytes) {
  const declared = Number(response.headers.get('content-length') ?? '')
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new AuditError('too-large', `response is ${declared} bytes, over the ${maxBytes} byte limit`)
  }
  if (response.body === null) return Buffer.alloc(0)
  const reader = response.body.getReader()
  const chunks = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.length
    if (total > maxBytes) {
      await reader.cancel().catch(() => {})
      throw new AuditError('too-large', `response exceeds the ${maxBytes} byte limit`)
    }
    chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength))
  }
  return Buffer.concat(chunks, total)
}

/** Fetch one URL with a timeout and a byte ceiling, mapping every failure to AuditError. */
async function request (url, options) {
  const timeout = AbortSignal.timeout(options.timeoutMs)
  const signal = options.signal === undefined ? timeout : AbortSignal.any([options.signal, timeout])
  let response
  try {
    response = await fetch(url, {
      signal,
      redirect: 'follow',
      headers: options.headers
    })
  } catch (error) {
    if (options.signal?.aborted === true) throw error
    const reason = error instanceof Error ? error.message : String(error)
    throw new AuditError('network', `request to ${url} failed: ${reason}`)
  }
  if (options.notFoundStatuses?.includes(response.status) === true) {
    await response.body?.cancel().catch(() => {})
    throw new AuditError('not-found', `${options.notFoundLabel ?? url} was not found (HTTP ${response.status})`)
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => {})
    throw new AuditError('network', `${url} answered ${response.status} ${response.statusText}`)
  }
  return await readBodyCapped(response, options.maxBytes)
}

/** Fetch one URL into a Buffer with a timeout, a byte ceiling and AuditError mapping. */
export async function requestBytes (url, options) {
  return await request(url, {
    signal: options.signal,
    timeoutMs: options.timeoutMs ?? 20_000,
    maxBytes: options.maxBytes,
    headers: { 'user-agent': USER_AGENT, ...options.headers },
    notFoundStatuses: options.notFoundStatuses,
    notFoundLabel: options.notFoundLabel
  })
}

/** Full packuments stay small for most packages; huge ones fall back to abbreviated metadata. */
const PACKUMENT_BYTES = 64 * 1024 * 1024
const ABBREVIATED_BYTES = 8 * 1024 * 1024

async function readPackument (url, accept, maxBytes, options) {
  const body = await request(url, {
    signal: options.signal,
    timeoutMs: 20_000,
    maxBytes,
    headers: { accept, 'user-agent': USER_AGENT },
    notFoundStatuses: [404],
    notFoundLabel: options.name
  })
  try {
    const parsed = JSON.parse(body.toString('utf8'))
    if (parsed === null || typeof parsed !== 'object') throw new Error('not an object')
    return parsed
  } catch (error) {
    throw new AuditError('network', `registry document for ${options.name} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`)
  }
}

/**
 * Fetch the packument (registry document) for `name`.
 * Very large packuments (hundreds of versions) exceed the cap; retry once with the
 * abbreviated `application/vnd.npm.install-v1+json` document, which still carries
 * `dist.tarball` but drops maintainers, publish times and license.
 * @returns {Promise<object>} the parsed registry document (`__abbreviated: true` on fallback).
 */
export async function fetchPackument (name, registry, signal) {
  const url = `${registry}/${name}`
  try {
    return await readPackument(url, 'application/json', PACKUMENT_BYTES, { signal, name })
  } catch (error) {
    if (!(error instanceof AuditError) || error.code !== 'too-large') throw error
  }
  const abbreviated = await readPackument(url, 'application/vnd.npm.install-v1+json', ABBREVIATED_BYTES, { signal, name })
  abbreviated.__abbreviated = true
  return abbreviated
}

/** Download one tarball into memory. */
export async function fetchTarball (url, options) {
  return await request(url, {
    signal: options.signal,
    timeoutMs: 60_000,
    maxBytes: options.maxBytes,
    headers: { accept: 'application/octet-stream', 'user-agent': USER_AGENT },
    notFoundStatuses: [404],
    notFoundLabel: `tarball of ${options.name ?? url}`
  })
}

/** Replace the tarball origin when auditing through a mirror. */
export function retargetTarball (tarballUrl, registry) {
  const base = resolveRegistry(registry)
  if (base === DEFAULT_REGISTRY) return tarballUrl
  try {
    const url = new URL(tarballUrl)
    if (url.origin !== DEFAULT_REGISTRY) return tarballUrl
    const mirror = new URL(base)
    url.protocol = mirror.protocol
    url.host = mirror.host
    return url.toString()
  } catch {
    return tarballUrl
  }
}
