import assert from 'node:assert/strict'
import { test } from 'node:test'

import { codeloadUrl, commitApiUrl, parseGitHubSpec } from '../src/github.js'

test('parseGitHubSpec reads user, repo and an optional ref', () => {
  assert.deepEqual(parseGitHubSpec('github:fanghengde/dsh-vetting'), { user: 'fanghengde', repo: 'dsh-vetting', ref: '' })
  assert.deepEqual(parseGitHubSpec('github:fanghengde/dsh-vetting#main'), { user: 'fanghengde', repo: 'dsh-vetting', ref: 'main' })
  assert.deepEqual(parseGitHubSpec('github:Fanghengde/dsh-vetting.git#v0.4.0'), { user: 'Fanghengde', repo: 'dsh-vetting', ref: 'v0.4.0' })
})

test('parseGitHubSpec rejects incomplete specs', () => {
  for (const spec of ['github:fanghengde', 'github:', 'github:/repo']) {
    assert.throws(() => parseGitHubSpec(spec), error => error.code === 'invalid-spec')
  }
})

test('commit and codeload URLs point at the pinned commit', () => {
  assert.equal(commitApiUrl('u', 'r', ''), 'https://api.github.com/repos/u/r/commits/HEAD')
  assert.equal(commitApiUrl('u', 'r', 'feature/x'), 'https://api.github.com/repos/u/r/commits/feature%2Fx')
  assert.equal(
    codeloadUrl('u', 'r', 'a'.repeat(40)),
    `https://codeload.github.com/u/r/tar.gz/${'a'.repeat(40)}`
  )
})
