import assert from 'node:assert/strict'
import { test } from 'node:test'
import { huntFor, type Field } from '../src/engine/hunt.ts'
import type { Artifact } from '../src/engine/types.ts'
import { areaOf } from '../src/pipeline/corpus.ts'
import { loadNames, Names, nameSlug, type Entry } from '../src/pipeline/names.ts'
import { ARCHIVE_DAYS, updateNews, type News, type Story } from '../src/pipeline/stories.ts'
import { finishedWeeks } from '../src/site/today.ts'
import { collectWho, whoPages } from '../src/site/who.ts'

const entries = await loadNames()
const names = new Names(entries)
const found = (title: string, text = ''): string[] => names.in(title, text).map(item => item.name)
const EMPTY: Field = { normal: [], attacks: [] }
const artifact = (kind: 'file' | 'registry', raw: string): Artifact => ({ kind, raw, program: '', platform: 'windows' }) as Artifact

test('a name in the headline counts, and one word in the text does not', () => {
  assert.deepEqual(found('Akira ransomware rebooting around EDR'), ['Akira'])
  assert.deepEqual(found('A quiet week', 'Akira was seen once.'), [])
  assert.deepEqual(found('A quiet week', 'Akira ran it. Akira left. Akira came back.'), ['Akira'])
})

test('new names are found by the way publishers write them, and ATT&CK ids are not names', () => {
  assert.deepEqual(found('Storm-3429 targets Ivanti'), ['Storm-3429'])
  assert.deepEqual(found('Mapped to TA0005 and T1059'), [])
})

test('a group and its malware with one name share one page', () => {
  assert.equal(names.find('INC Ransomware')?.name, 'INC Ransom')
  assert.equal(names.find('Akira')?.kind, 'group')
})

test('every known name has its own address', () => {
  assert.ok(entries.every(entry => /^[a-z0-9-]+$/.test(nameSlug(entry.name))))
})

test('a name from an article cannot place markup on its page', () => {
  const entry: Entry = { id: 'G1', kind: 'group', name: '<b>x', about: '<script>1</script>', also: ['<i>y'], techniques: [] }
  const url = 'https://example.net/a'
  const who = collectWho(new Map([[url, [{ name: '<b>x', kind: 'group', id: 'G1' }]]]), [entry], [{ url, title: '<img src=x>', source: '<u>', date: '2026-12-28' }], new Map())
  assert.equal(who.size, 1)
  const html = whoPages({ who, dossiers: new Map(), attack: { version: '', tactics: [], techniques: {} } as never, normal: 1, updated: '2026-12-28', rulesFor: () => 0 }).map(page => page.body).join('')
  assert.doesNotMatch(html, /<script|<img|<b>x|<i>y|<u>/)
})

test('files and keys that every Windows has are no hunt, and the same name elsewhere is', () => {
  for (const raw of ['C:\\Windows\\System32\\ntdll.dll', '%SystemRoot%\\System32\\taskmgr.exe', 'C:\\Windows\\System32\\drivers\\wd\\WdFilter.sys', 'C:\\Windows\\Temp\\[0-9a-f]{32}.exe']) assert.equal(huntFor(artifact('file', raw), 'x', EMPTY), null, raw)
  for (const raw of ['HKCU\\Software\\Microsoft\\Office\\*\\Common\\DRM', 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\malicious_key_name']) assert.equal(huntFor(artifact('registry', raw), 'x', EMPTY), null, raw)
  assert.deepEqual(huntFor(artifact('file', 'C:\\Windows\\Fonts\\taskhostw.exe'), 'x', EMPTY)?.all, ['\\fonts\\taskhostw.exe'])
  assert.ok(huntFor(artifact('registry', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SystemHelper'), 'x', EMPTY))
})

const story = (published: string): Story => ({ url: `https://example.net/${published}`, source: 'a', sourceName: 'A', title: 'A', summary: '', published, cves: [], areas: [], signals: [] }) as unknown as Story

test('only whole weeks have a page, from Monday to Sunday', () => {
  const weeks = finishedWeeks({ updated: '2026-12-28', stories: ['2026-12-09', '2026-12-16', '2026-12-27', '2026-12-28'].map(story) })
  assert.deepEqual(weeks, [{ from: '2026-12-21', to: '2026-12-27' }, { from: '2026-12-14', to: '2026-12-20' }])
  assert.deepEqual(finishedWeeks({ updated: '2026-12-28', stories: [] }), [])
})

test('stories stay for the archive, and no longer', () => {
  const news: News = { updated: '2026-12-27', catalog: '', exploited: [], stories: [story('2026-10-01'), story('2025-01-01')] }
  assert.deepEqual(updateNews(news, [], undefined, '2026-12-28').stories.map(item => item.published), ['2026-10-01'])
  assert.ok(ARCHIVE_DAYS > 365)
})

test('a rule is sorted by the logs that it reads', () => {
  assert.equal(areaOf('rules/windows/process_creation/a.yml'), 'Windows')
  assert.equal(areaOf('rules/linux/auditd/a.yml'), 'Linux')
})
