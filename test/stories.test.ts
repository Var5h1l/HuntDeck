import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ReportRecord } from '../src/pipeline/store.ts'
import { areasOf, isPromotion, mainCves, rank, readCatalog, teaser, updateNews, type News, type Story } from '../src/pipeline/stories.ts'
import type { Ranked } from '../src/pipeline/stories.ts'
import { todayPages } from '../src/site/today.ts'
import { dayBoard, weekBoard } from '../src/site/board.ts'

const TODAY = '2026-12-28'
const story = (change: Partial<Story>): Story => ({
  url: 'https://example.net/a', source: 'a', sourceName: 'A', title: 'A post', published: TODAY, added: TODAY, summary: '', cves: [], exploited: [], ...change,
})
const none = () => ({ commands: 0, platforms: [] })
const entry = (cveID: string, dateAdded: string) => ({ cveID, dateAdded, vendorProject: 'V', product: 'P', vulnerabilityName: 'N', shortDescription: 'D', knownRansomwareCampaignUse: 'Unknown' })
const list = (...extra: ReturnType<typeof entry>[]): string =>
  JSON.stringify({ dateReleased: '2026-12-23T17:48:01Z', vulnerabilities: [...Array.from({ length: 500 }, (_, i) => entry(`CVE-2020-${1000 + i}`, '2021-11-03')), ...extra] })

test('a flaw mentioned in passing does not make a story about it', () => {
  // The Halo2Shell report mentions an old Outlook flaw, which CISA lists.
  assert.deepEqual(mainCves('Public "Halo2Shell" exploit', 'Attackers take control of a server.'), [])
  assert.deepEqual(mainCves('Exploitation of NemesIIS (CVE-2026-142748)', 'cve-2026-142748 and CVE-2026-145705'), ['CVE-2026-142748', 'CVE-2026-145705'])
})

test('adverts are left out and research stays', () => {
  for (const title of ['Join us for a webinar on XDR', 'Microsoft named a Leader in the 2026 report', 'ISC Stormcast For Monday', 'Introducing our new agent', 'Adversary Infrastructure New Huntress ITDR Feature']) assert.ok(isPromotion(title), title)
  for (const title of ['A new Rekoobe variant seen in the wild', 'Abuse With RMMs: The Needle in a Haystack', 'Storm-3429 targets Ivanti integration credentials', 'New features of the Medusa ransomware']) assert.ok(!isPromotion(title), title)
})

test('a summary is prose, and stops at the end of a sentence', () => {
  const first = 'Check Point Research first identified the group in October while it tracked attacks on energy companies in the region.'
  assert.equal(teaser(`Key Notes Introduction ${first}`), first)
  assert.equal(teaser(`Overview${first}`), first)
  assert.equal(teaser('.NET, CVE-2026-1, Microsoft, Windows, Zero-day vulnerabilities, Vulnerabilities and exploits', [first]), first)
  assert.equal(teaser('Written by: Jane Doe, John Doe', ['Written by: Jane Doe, John Doe', first]), first)
  assert.equal(teaser(`${first} ${first} ${first}`), `${first} ${first}`)
  assert.equal(teaser('a, b, c'), '')
})

test('exploited comes first, a day costs points, and one flaw is one story', () => {
  const ranked = rank([
    story({ url: 'https://example.net/general', title: 'Wireshark released' }),
    story({ url: 'https://example.net/listed', title: 'Bug', cves: ['CVE-2026-1111'], exploited: ['CVE-2026-1111'], published: '2026-12-26' }),
    story({ url: 'https://example.net/second', title: 'Our view of the bug', cves: ['CVE-2026-1111'], exploited: ['CVE-2026-1111'], published: '2026-12-25' }),
    story({ url: 'https://example.net/poc', title: 'Public exploit code for a mail server' }),
  ], none, TODAY)
  assert.deepEqual(ranked.map(item => item.url.split('/').at(-1)), ['listed', 'poc', 'general'])
  assert.deepEqual(ranked[0]!.also.map(item => item.url), ['https://example.net/second'])
  assert.deepEqual(ranked.map(item => item.useful), [true, true, false])
  assert.deepEqual(ranked[0]!.reasons, ['Exploited, says CISA'])
})

test('areas come from the text and from the commands', () => {
  assert.deepEqual(areasOf('A backdoor for Linux servers'), ['Linux'])
  assert.deepEqual(areasOf('An intrusion', ['windows']), ['Windows'])
  assert.deepEqual(areasOf('A fake Cloudflare check'), [])
})

test('a broken CISA answer throws, and the list from before stays', () => {
  assert.throws(() => readCatalog('<html>', TODAY))
  assert.throws(() => readCatalog('{"vulnerabilities":[]}', TODAY))
  const catalog = readCatalog(list(entry('CVE-2026-1111', '2026-12-23'), entry('not a cve', '2026-12-23')), TODAY)
  assert.deepEqual(catalog.recent.map(item => item.cve), ['CVE-2026-1111'])
  const empty: News = { updated: '', catalog: '', exploited: [], stories: [] }
  const found = [story({ cves: ['CVE-2026-1111'] }), story({ url: 'https://example.net/old', published: '2025-10-01' })]
  const first = updateNews(empty, found, catalog, '2026-12-28')
  assert.deepEqual(first.stories.map(item => item.exploited), [['CVE-2026-1111']])
  const next = updateNews(first, found, undefined, '2026-12-29')
  assert.equal(next.catalog, '2026-12-23')
  assert.equal(next.exploited.length, 1)
  assert.deepEqual(next.stories, first.stories, 'a known story keeps its first day and its mark')
})

const page = (news: News) => todayPages({ news, reports: [] as ReportRecord[], commandsOf: () => [], fresh: [], named: new Map(), sightings: [], attack: { version: '', tactics: [], techniques: {} }, url: 'https://example.org', hunts: 1, missed: 1 }).map(item => item.body).join('')

test('text from a feed cannot place markup or script links on the page', () => {
  const html = page({ updated: TODAY, catalog: TODAY, exploited: [{ cve: 'CVE-2026-1', vendor: '<b>', product: '"x', name: '', text: '<img src=x>', added: TODAY, ransomware: false }],
    stories: [story({ url: 'javascript:alert(1)', title: '<script>alert(1)</script> in the wild', summary: '<img src=x onerror=y>', sourceName: '<i>' })] })
  assert.ok(!/<script|<img|<b>&|<i>|javascript:/.test(html))
})

test('a day without news says so, and an unread list is not an empty one', () => {
  const html = page({ updated: TODAY, catalog: '', exploited: [], stories: [] })
  assert.match(html, /No story of the last seven days has something/)
  assert.match(html, /The list could not be read yet/)
  assert.doesNotMatch(html, /Nothing was added/)
  assert.match(page({ updated: TODAY, catalog: TODAY, exploited: [], stories: [] }), /Nothing was added in the last 14 days/)
})

test('the cards of a day fill their rows, and the story at the top is not the large one', () => {
  const event = (n: number): Ranked => ({ ...story({ url: `https://example.org/${n}`, title: `Story ${n}` }), also: [], kind: 'flaw' }) as unknown as Ranked
  const entries = Array.from({ length: 11 }, (_, i) => ({ story: event(i), event: event(i) }))
  const [open = '', folded = ''] = dayBoard(entries, event(0)).split('<details')
  assert.equal(open.match(/<li class="tile/g)?.length, 9)
  assert.match(open, /class="tile k-flaw big">[^]*?Story 1</)
  assert.match(folded, /2 more[^]*Story 0</)
  assert.equal(dayBoard(entries.slice(0, 3)).match(/<li class="tile/g)?.length, 3)
  const bad = { ...event(1), url: 'javascript:alert(1)', title: '<img src=x>' } as Ranked
  assert.doesNotMatch(dayBoard([{ story: bad, event: bad }]), /javascript:|<img/)
})

test('the week in short counts every command once, and leaves out what it does not know', () => {
  const html = weekBoard({ from: TODAY, to: TODAY, flaws: { total: 0, products: [] }, names: [], techniques: [], commands: { total: 5, silent: 2 } })
  assert.equal(html.match(/<rect/g)?.length, 5)
  assert.equal(html.match(/class="on"/g)?.length, 2)
  assert.doesNotMatch(html, /Patch first|Hunt first|In the reports|Most used/)
  assert.match(weekBoard({ from: TODAY, to: TODAY, flaws: { total: 0, products: [] }, names: [], techniques: [], commands: { total: 0, silent: 0 } }), /Nothing to sum up/)
})

test('today lists what was published last, also when nothing in it can be hunted', () => {
  const stories = [story({ url: 'https://example.org/quiet', title: 'A buyer checklist', summary: 'How to choose a vendor.', cves: [], published: TODAY })]
  assert.match(page({ updated: TODAY, catalog: TODAY, exploited: [], stories }), /Published today<\/h2>[^]*?A buyer checklist/)
  const html = page({ updated: TODAY, checked: `${TODAY}T10:37Z`, catalog: TODAY, exploited: [], stories: [] })
  assert.ok(!html.includes('id="newest"'))
  assert.match(html, /Feeds last read <time id="checked" datetime="[\dT:-]+Z">[^<]+, 10:37 UTC</)
  assert.ok(!page({ updated: TODAY, checked: '"><b>', catalog: TODAY, exploited: [], stories: [] }).includes('Feeds last read'))
})
