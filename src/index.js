/** DSH bundle entry: registers the `plugin_audit` tool. @module dsh-vetting */

import { auditSpec } from './audit.js'
import { renderReport } from './report.js'

export const name = 'dsh-vetting'
export const inject = ['tools']

const EVIDENCE = {
  type: 'object',
  additionalProperties: false,
  required: ['file', 'line', 'text'],
  properties: {
    file: { type: 'string' },
    line: { type: 'integer' },
    text: { type: 'string' }
  }
}

const FINDING = {
  type: 'object',
  additionalProperties: false,
  required: ['rule', 'severity', 'count', 'note', 'evidence'],
  properties: {
    rule: { type: 'string' },
    severity: { type: 'string', enum: ['high', 'warn', 'info'] },
    count: { type: 'integer' },
    note: { type: 'string' },
    evidence: { type: 'array', items: EVIDENCE }
  }
}

/** Fixed report shape; every field is present so `render` never guards. */
export const REPORT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['ok', 'spec', 'source', 'verdict', 'problem', 'reason', 'provenance', 'payload', 'hooks', 'manifest', 'findings', 'hosts', 'scan', 'limits'],
  properties: {
    ok: { type: 'boolean' },
    spec: { type: 'string' },
    source: {
      type: 'object',
      additionalProperties: false,
      required: ['kind', 'path', 'fingerprint', 'files', 'bytes'],
      properties: {
        kind: { type: 'string' },
        path: { type: 'string' },
        fingerprint: { type: 'string' },
        files: { type: 'integer' },
        bytes: { type: 'integer' }
      }
    },
    verdict: { type: 'string', enum: ['ok', 'review', 'reject', 'unknown'] },
    problem: { type: 'string' },
    reason: { type: 'string' },
    provenance: {
      type: 'object',
      additionalProperties: false,
      required: ['name', 'version', 'maintainers', 'published', 'repository', 'license', 'integrity', 'dependencies', 'peerDependencies'],
      properties: {
        name: { type: 'string' },
        version: { type: 'string' },
        maintainers: { type: 'array', items: { type: 'string' } },
        published: { type: 'string' },
        repository: { type: 'string' },
        license: { type: 'string' },
        integrity: { type: 'string' },
        dependencies: { type: 'integer' },
        peerDependencies: { type: 'integer' }
      }
    },
    payload: {
      type: 'object',
      additionalProperties: false,
      required: ['files', 'bytes'],
      properties: {
        files: { type: 'integer' },
        bytes: { type: 'integer' }
      }
    },
    hooks: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['name', 'command'],
        properties: {
          name: { type: 'string' },
          command: { type: 'string' }
        }
      }
    },
    manifest: {
      type: 'object',
      additionalProperties: false,
      required: ['bundle', 'clientInject', 'patch', 'patchRows'],
      properties: {
        bundle: { type: 'string' },
        clientInject: { type: 'array', items: { type: 'string' } },
        patch: { type: 'string' },
        patchRows: { type: 'array', items: { type: 'string' } }
      }
    },
    findings: { type: 'array', items: FINDING },
    hosts: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['host', 'count', 'unexpected'],
        properties: {
          host: { type: 'string' },
          count: { type: 'integer' },
          unexpected: { type: 'boolean' }
        }
      }
    },
    scan: {
      type: 'object',
      additionalProperties: false,
      required: ['filesScanned', 'filesSkipped', 'bytesScanned', 'cached'],
      properties: {
        filesScanned: { type: 'integer' },
        filesSkipped: { type: 'integer' },
        bytesScanned: { type: 'integer' },
        cached: { type: 'boolean' }
      }
    },
    limits: { type: 'array', items: { type: 'string' } }
  }
}

const PARAMETERS = {
  type: 'object',
  additionalProperties: false,
  required: ['spec'],
  properties: {
    spec: {
      type: 'string',
      description: 'Package spec to audit: "name", "name@version", "@scope/name", "@scope/name@version", or a local directory ("file:./dir", "link:../dir", or a path). Git URLs and remote tarballs are rejected.'
    },
    registry: {
      type: 'string',
      description: 'Optional registry base URL; defaults to https://registry.npmjs.org.'
    }
  }
}

/** Validate and normalize tool arguments. */
function readArgs (args) {
  const input = args !== null && typeof args === 'object' ? args : {}
  const spec = typeof input.spec === 'string' ? input.spec.trim() : ''
  if (spec === '') throw new Error('`spec` must be a non-empty package spec')
  const registry = typeof input.registry === 'string' && input.registry.trim() !== '' ? input.registry.trim() : undefined
  return { spec, registry }
}

/** @param {import('cordis').Context} ctx */
export function apply (ctx) {
  ctx.tools.register({
    name: 'plugin_audit',
    description: 'Audit a DSH plugin before installing it. For a published npm package it downloads the registry tarball and verifies the published digest; for a local directory ("file:", "link:" or a path) it snapshots the files in place and fingerprints them. Both paths report install hooks, the dsh manifest, code-scan findings with file:line evidence, external hosts and a graded verdict (ok|review|reject|unknown). Read-only: nothing is written to disk and nothing is installed.',
    parameters: PARAMETERS,
    output: {
      schema: REPORT_SCHEMA,
      render: (_args, value) => [{ type: 'text', text: renderReport(value) }]
    },
    timeoutMs: 120_000,
    isConcurrencySafe: true,
    async execute (args, exec) {
      const { spec, registry } = readArgs(args)
      return await auditSpec(spec, { registry, signal: exec?.signal })
    }
  })
}
