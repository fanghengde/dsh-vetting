/** DSH bundle entry: registers the `plugin_vetting` tool. @module dsh-vetting */

import { auditWithCompare } from './audit.js'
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

const DIFF_FINDING = {
  type: 'object',
  additionalProperties: false,
  required: ['rule', 'severity', 'count'],
  properties: {
    rule: { type: 'string' },
    severity: { type: 'string', enum: ['high', 'warn', 'info'] },
    count: { type: 'integer' }
  }
}

const DIFF_HOST = {
  type: 'object',
  additionalProperties: false,
  required: ['host', 'count'],
  properties: {
    host: { type: 'string' },
    count: { type: 'integer' }
  }
}

const DIFF_HOOK = {
  type: 'object',
  additionalProperties: false,
  required: ['name', 'command'],
  properties: {
    name: { type: 'string' },
    command: { type: 'string' }
  }
}

/** A file bucket: true total in `count`, up to ten sorted paths in `paths`. */
const DIFF_FILES = {
  type: 'object',
  additionalProperties: false,
  required: ['count', 'paths'],
  properties: {
    count: { type: 'integer' },
    paths: { type: 'array', items: { type: 'string' } }
  }
}

/** Fixed report shape; every field is present so `render` never guards. */
export const REPORT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['ok', 'spec', 'source', 'install', 'verdict', 'problem', 'reason', 'provenance', 'payload', 'hooks', 'manifest', 'findings', 'hosts', 'scan', 'limits', 'diff'],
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
    install: {
      type: 'object',
      additionalProperties: false,
      required: ['spec', 'registry', 'package', 'version', 'integrity', 'fingerprint'],
      properties: {
        spec: { type: 'string' },
        registry: { type: 'string' },
        package: { type: 'string' },
        version: { type: 'string' },
        integrity: { type: 'string' },
        fingerprint: { type: 'string' }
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
    limits: { type: 'array', items: { type: 'string' } },
    diff: {
      type: 'object',
      additionalProperties: false,
      required: ['from', 'to', 'verdictFrom', 'verdictTo', 'findingsAdded', 'findingsRemoved', 'hostsAdded', 'hostsRemoved', 'hooksAdded', 'hooksRemoved', 'filesAdded', 'filesRemoved', 'filesChanged', 'patchChanged', 'integrityChanged'],
      properties: {
        from: { type: 'string' },
        to: { type: 'string' },
        verdictFrom: { type: 'string' },
        verdictTo: { type: 'string' },
        findingsAdded: { type: 'array', items: DIFF_FINDING },
        findingsRemoved: { type: 'array', items: DIFF_FINDING },
        hostsAdded: { type: 'array', items: DIFF_HOST },
        hostsRemoved: { type: 'array', items: DIFF_HOST },
        hooksAdded: { type: 'array', items: DIFF_HOOK },
        hooksRemoved: { type: 'array', items: DIFF_HOOK },
        filesAdded: DIFF_FILES,
        filesRemoved: DIFF_FILES,
        filesChanged: DIFF_FILES,
        patchChanged: { type: 'boolean' },
        integrityChanged: { type: 'boolean' }
      }
    }
  }
}

const PARAMETERS = {
  type: 'object',
  additionalProperties: false,
  required: ['spec'],
  properties: {
    spec: {
      type: 'string',
      description: 'What to audit: "name", "name@version", "@scope/name[@version]", a local directory ("file:./dir", "link:../dir", or a path), or "github:user/repo[#ref]". Git URLs and remote tarballs are rejected.'
    },
    compare: {
      type: 'string',
      description: 'Optional second spec to diff against, e.g. the previous version ("dsh-x@0.3.0"). Both sides are audited with the same rules; the result gains a `diff` block (findings, hosts, hooks, files, patch changed).'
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
  const compare = typeof input.compare === 'string' && input.compare.trim() !== '' ? input.compare.trim() : ''
  const registry = typeof input.registry === 'string' && input.registry.trim() !== '' ? input.registry.trim() : undefined
  return { spec, compare, registry }
}

/** @param {import('cordis').Context} ctx */
export function apply (ctx) {
  ctx.tools.register({
    name: 'plugin_vetting',
    description: 'Audit a DSH plugin before installing it. For a published npm package it downloads the registry tarball and verifies the published digest; for a local directory ("file:", "link:" or a path) it snapshots the files in place and fingerprints them; for "github:user/repo[#ref]" it resolves one commit and fingerprints that archive. Every source reports install hooks, the dsh manifest, code-scan findings with file:line evidence, external hosts, a copy-pasteable install identity and a graded verdict (ok|review|reject|unknown). Pass `compare` to diff against another version. Read-only: nothing is written to disk and nothing is installed.',
    parameters: PARAMETERS,
    output: {
      schema: REPORT_SCHEMA,
      render: (_args, value) => [{ type: 'text', text: renderReport(value) }]
    },
    timeoutMs: 120_000,
    isConcurrencySafe: true,
    async execute (args, exec) {
      const { spec, compare, registry } = readArgs(args)
      return await auditWithCompare(spec, { compare, registry, signal: exec?.signal })
    }
  })
}
