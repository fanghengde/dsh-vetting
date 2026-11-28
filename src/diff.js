/** Version comparison: what changed between two completed audits. @module dsh-vetting/diff */

import { SEVERITY_RANK } from './rules.js'

const MAX_LIST = 10

/** Label a report the way the section header does: `name@version`, else the raw spec. */
function labelOf (report) {
  const name = report.provenance.name
  const version = report.provenance.version
  return name !== '' && version !== '' ? `${name}@${version}` : report.spec
}

function ruleEntries (findings) {
  const seen = new Map()
  for (const finding of findings) {
    const known = seen.get(finding.rule)
    if (known === undefined) seen.set(finding.rule, { rule: finding.rule, severity: finding.severity, count: finding.count })
    else known.count += finding.count
  }
  return seen
}

function hostEntries (hosts) {
  const seen = new Map()
  for (const host of hosts) seen.set(host.host, { host: host.host, count: host.count })
  return seen
}

function hookEntries (hooks) {
  const seen = new Map()
  for (const hook of hooks) seen.set(hook.name, { name: hook.name, command: hook.command })
  return seen
}

function limitBySeverity (entries) {
  return entries
    .sort((a, b) => (SEVERITY_RANK[a.severity] ?? 3) - (SEVERITY_RANK[b.severity] ?? 3) || b.count - a.count)
    .slice(0, MAX_LIST)
    .map(entry => ({ rule: entry.rule, severity: entry.severity, count: entry.count }))
}

/** Entries in `next` whose key is absent from `previous`. */
function onlyIn (previous, next) {
  return [...next.values()].filter(entry => !previous.has(entryKey(entry)))
}

function entryKey (entry) {
  return entry.rule ?? entry.host ?? entry.name
}

/** Count how the file index changed: keys added, removed, same key with a different token. */
function fileCounts (fromIndex, toIndex) {
  let added = 0
  let removed = 0
  let changed = 0
  for (const [path, token] of toIndex) {
    if (!fromIndex.has(path)) added += 1
    else if (fromIndex.get(path) !== token) changed += 1
  }
  for (const path of fromIndex.keys()) if (!toIndex.has(path)) removed += 1
  return { added, removed, changed }
}

/** An empty diff, used when the comparison cannot be made. */
export function emptyDiff () {
  return {
    from: '',
    to: '',
    verdictFrom: '',
    verdictTo: '',
    findingsAdded: [],
    findingsRemoved: [],
    hostsAdded: [],
    hostsRemoved: [],
    hooksAdded: [],
    hooksRemoved: [],
    filesAdded: 0,
    filesRemoved: 0,
    filesChanged: 0,
    patchChanged: false,
    integrityChanged: false
  }
}

/**
 * Compare two completed audits.
 * @param {{report: object, index: Map<string, string>}} from - the older side.
 * @param {{report: object, index: Map<string, string>}} to - the newer side.
 * @returns {object} the fixed-shape diff block.
 */
export function buildDiff (from, to) {
  const before = from.report
  const after = to.report
  const diff = emptyDiff()
  diff.from = labelOf(before)
  diff.to = labelOf(after)
  diff.verdictFrom = before.verdict
  diff.verdictTo = after.verdict

  const beforeRules = ruleEntries(before.findings)
  const afterRules = ruleEntries(after.findings)
  diff.findingsAdded = limitBySeverity(onlyIn(beforeRules, afterRules))
  diff.findingsRemoved = limitBySeverity(onlyIn(afterRules, beforeRules))

  diff.hostsAdded = onlyIn(hostEntries(before.hosts), hostEntries(after.hosts))
    .sort((a, b) => b.count - a.count).slice(0, MAX_LIST)
  diff.hostsRemoved = onlyIn(hostEntries(after.hosts), hostEntries(before.hosts))
    .sort((a, b) => b.count - a.count).slice(0, MAX_LIST)

  diff.hooksAdded = onlyIn(hookEntries(before.hooks), hookEntries(after.hooks))
  diff.hooksRemoved = onlyIn(hookEntries(after.hooks), hookEntries(before.hooks))

  const counts = fileCounts(from.index, to.index)
  diff.filesAdded = counts.added
  diff.filesRemoved = counts.removed
  diff.filesChanged = counts.changed
  diff.patchChanged = before.manifest.patch !== after.manifest.patch ||
    before.manifest.patchRows.join('\n') !== after.manifest.patchRows.join('\n')
  diff.integrityChanged = before.provenance.integrity !== '' && after.provenance.integrity !== '' &&
    before.provenance.integrity !== after.provenance.integrity
  return diff
}

/** True when nothing but the identity moved; useful for tests and renderers. */
export function diffIsEmpty (diff) {
  return diff.findingsAdded.length === 0 && diff.findingsRemoved.length === 0 &&
    diff.hostsAdded.length === 0 && diff.hostsRemoved.length === 0 &&
    diff.hooksAdded.length === 0 && diff.hooksRemoved.length === 0 &&
    diff.filesAdded === 0 && diff.filesRemoved === 0 && diff.filesChanged === 0 &&
    !diff.patchChanged
}
