#!/usr/bin/env node
/** Dev-only smoke harness: audits one spec (registry package or local directory) without the DSH runtime. */

import path from 'node:path'
import { auditSpec } from '../src/audit.js'
import { renderReport } from '../src/report.js'

const argv = process.argv.slice(2)
const json = argv.includes('--json')
const positional = argv.filter(argument => argument !== '--json')
const dirFlag = positional.indexOf('--dir')
const spec = dirFlag >= 0
  ? path.resolve(positional[dirFlag + 1] ?? '.')
  : (positional[0] ?? '')

try {
  const report = await auditSpec(spec)
  if (json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  } else {
    process.stdout.write(`${renderReport(report)}\n`)
  }
  process.exitCode = report.ok ? 0 : 2
} catch (error) {
  process.stderr.write(`smoke failed: ${error instanceof Error ? error.stack : String(error)}\n`)
  process.exitCode = 1
}
