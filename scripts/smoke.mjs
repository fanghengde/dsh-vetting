#!/usr/bin/env node
/** Dev-only smoke harness: audits one spec (registry package, directory or GitHub repo) without the DSH runtime. */

import path from 'node:path'
import { auditWithCompare } from '../src/audit.js'
import { renderReport } from '../src/report.js'

const argv = process.argv.slice(2)
const json = argv.includes('--json')
const positional = argv.filter(argument => argument !== '--json')

/** Read `--flag value` and remove both from the positional list. */
function takeFlag (flag) {
  const at = positional.indexOf(flag)
  if (at < 0) return ''
  const value = positional[at + 1] ?? ''
  positional.splice(at, 2)
  return value
}

const dir = takeFlag('--dir')
const compare = takeFlag('--compare')
const spec = dir !== '' ? path.resolve(dir) : (positional[0] ?? '')

try {
  const report = await auditWithCompare(spec, { compare })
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
