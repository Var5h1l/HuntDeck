import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Events, kindOf } from '../src/pipeline/events.ts'
import { parseFeed } from '../src/pipeline/feeds.ts'
import { isPromotion, rank, updateNews, type News, type Story } from '../src/pipeline/stories.ts'

let n = 0
const story = (title: string, more: Partial<Story> = {}): Story => ({
  url: `https://${more.source ?? 'a'}.com/${n++}`, source: 'a', sourceName: 'A', title, published: '2026-12-27', added: '2026-12-27', summary: '', cves: [], exploited: [], ...more,
})
const filler = Array.from({ length: 200 }, (_, i) => story(`Story number${i} about subject${i} and topic${i % 7}`, { source: `x${i}` }))

test('a story gets the subject that a reader would look under', () => {
  for (const [title, kind] of [
    ['Rogers warns of data breach impacting internet and TV customers', 'breach'],
    ['Academic publishing giant Springer Nature hit by cyberattack', 'breach'],
    ['Critical Cacti Flaw Lets Attackers Create Admin Accounts', 'flaw'],
    ['Vulnerability in Wing FTP Server software', 'flaw'],
    ['Hackers Backdoor 9 AdalFlow Releases on PyPI With Stealer', 'campaign'],
    ['Alleged ShinyHunters Members, BreachForums Founders Indicted', 'law'],
    ['pymilvus Compromised on PyPI: Version 3.0.6 Ships a Credential Stealer', 'campaign'],
    ['PaperCut NG/MF Zero-Days Hit by AI-Generated Attacks', 'flaw'],
    ['How we traced an intruder with one query', 'research'],
  ] as const) assert.equal(kindOf(story(title)), kind, title)
  assert.equal(kindOf(story('Kali Linux 2026.4 released', { press: true })), 'other')
  assert.equal(kindOf(story('Recap: iPhone 0-Day, W3C Breach and More', { press: true })), 'other', 'many events in one post are none of them')
})

test('articles about one event are joined, and others are not', () => {
  const pairs: [string, string, boolean][] = [
    ['Mistral AI discloses breach, asks users to rotate credentials', 'Intruder Breached Mistral AI\u2019s Vibe Sandboxes, Exposure of Customer Code', true],
    ['Rogers warns of data breach impacting internet and TV customers', 'Canadian Telecom Giant Rogers Discloses Second Data Breach of 2026', true],
    ['Rogers warns of data breach impacting customers', 'Vodafone warns of data breach impacting customers', false],
    ['New backdoor targets Linux servers', 'New stealer targets macOS users', false],
  ]
  for (const [one, two, same] of pairs) {
    const a = story(one, { source: 'one', summary: one.startsWith('Mistral') ? 'The French company asks customers of its Vibe service to act.' : one.startsWith('Rogers') ? 'Canadian telecommunications giant Rogers Communications is warning customers after attackers gained access to an internal system.' : '' })
    const b = story(two, { source: 'two' })
    assert.equal(new Events([...filler, a, b]).same(a, b), same, `${one} / ${two}`)
    assert.equal(new Events([...filler, a, b]).same(a, { ...b, published: '2026-12-01' }), same)
    const late = { ...b, published: '2026-12-01' }
    assert.equal(new Events([...filler, a, late]).same(a, late), false, 'weeks apart is another event')
  }
})

test('the research leads a joined story, and the newspaper stays as a second source', () => {
  const press = story('Hackers Exploit Halo2Shell Zero-Day in the Wild', { source: 'press', press: true, cves: ['CVE-2026-1111'], exploited: ['CVE-2026-1111'] })
  const lab = story('Halo2Shell: what the attackers ran', { source: 'lab', cves: ['CVE-2026-1111'] })
  const [first, ...rest] = rank([press, lab], () => ({ commands: 0, platforms: [] }), '2026-12-27')
  assert.equal(first!.url, lab.url)
  assert.deepEqual(first!.also.map(item => item.url), [press.url])
  assert.equal(first!.kind, 'flaw')
  assert.ok(first!.reasons.includes('Exploited, says CISA'))
  assert.equal(rest.length, 0)
})

test('adverts stay out, also those of the new publishers', () => {
  for (const title of ['CrowdStrike Named a Visionary Leader in Two 2026 Frost Radar Reports', 'Best deception technology vendors in 2027', 'Top 7 Microsoft Defender for Cloud alternatives in 2026', '[VIRTUAL EVENT] Know Your Attack Surface']) assert.ok(isPromotion(title), title)
  for (const title of ['Top court rules on spyware', 'Attackers use trusted tools to hide', 'PaperCut warns of active exploitation']) assert.ok(!isPromotion(title), title)
})

test('newspapers leave the archive after some weeks, except for flaws and breaches', () => {
  const old = { published: '2026-10-01', press: true as const }
  const stories = [story('Gemini gets a new rule', old), story('Rogers warns of data breach impacting customers', old), story('What a loader does', { published: '2026-10-01' })]
  const news = updateNews({ updated: '', catalog: '', exploited: [], stories } as News, [], undefined, '2026-12-28')
  assert.deepEqual(news.stories.map(item => item.title).sort(), ['Rogers warns of data breach impacting customers', 'What a loader does'])
})

test('a feed without a summary still gives a story', () => {
  const [item] = parseFeed('<rss><channel><item><title>A</title><link>https://a.com/1</link><pubDate>Mon, 28 Dec 2026 10:00:00 GMT</pubDate></item></channel></rss>', 'a')
  assert.equal(item!.summary, '')
})
