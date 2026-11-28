/** Version comparison: what changed between two completed audits. @module dsh-vetting/diff */

import { SEVERITY_RANK } from './rules.js'

const MAX_LIST = 10

/**
 * Label a report the way the section header does: `<kind>:<name>@<version>`, so a
 * local checkout and a published release of the same version stay distinguishable.
 */
function labelOf (report) {
  const name = report.provenance.name
  const version = report.provenance.version
  const label = name !== '' && version !== '' ? `${name}@${version}` : report.spec
  const kind = report.source?.kind ?? ''
  return kind === '' ? label : `${kind}:${label}`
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

function byPath (left, right) {
  return left < right ? -1 : left > right ? 1 : 0
}

/**
 * How the file index changed: paths added, removed, and kept with a different
 * token. Every list is sorted and capped so a diff stays readable; `count` is
 * always the true total.
 * @returns {{added: {count: number, paths: string[]}, removed: {count: number, paths: string[]}, changed: {count: number, paths: string[]}}}
 */
function fileChanges (fromIndex, toIndex) {
  const added = []
  const removed = []
  const changed = []
  for (const [path, token] of toIndex) {
    if (!fromIndex.has(path)) added.push(path)
    else if (fromIndex.get(path) !== token) changed.push(path)
  }
  for (const path of fromIndex.keys()) if (!toIndex.has(path)) removed.push(path)
  const bucket = paths => ({ count: paths.length, paths: paths.sort(byPath).slice(0, MAX_LIST) })
  return { added: bucket(added), removed: bucket(removed), changed: bucket(changed) }
}

function emptyFiles () {
  return { count: 0, paths: [] }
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
    filesAdded: emptyFiles(),
    filesRemoved: emptyFiles(),
    filesChanged: emptyFiles(),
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

  const files = fileChanges(from.index, to.index)
  diff.filesAdded = files.added
  diff.filesRemoved = files.removed
  diff.filesChanged = files.changed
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
    diff.filesAdded.count === 0 && diff.filesRemoved.count === 0 && diff.filesChanged.count === 0 &&
    !diff.patchChanged
}
