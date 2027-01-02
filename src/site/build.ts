import { ACCURACY, BASELINE } from '../cli/measure.ts'
import { Shield } from '../safe.ts'
import { siteOf } from '../pipeline/feeds.ts'
import { openDesk, type DeskFiles } from '../triage/desk.ts'
import type { Accuracy } from '../triage/score.ts'
import type { Baseline } from '../triage/baseline.ts'
import { zip } from './zip.ts'
import { build } from 'esbuild'
import { createHash } from 'node:crypto'
import { copyFile, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { byInterest } from '../editorial/compose.ts'
import { plainTypography } from '../editorial/style.ts'
import { Engine } from '../engine/verdict.ts'
import { loadBriefs, type StoredBrief } from '../pipeline/briefs.ts'
import { loadCorpus, microsoftQuery } from '../pipeline/corpus.ts'
import { loadStarts } from '../pipeline/starts.ts'
import { offers, storyNotes } from './story.ts'
import { loadTranslations, queriesFor } from '../pipeline/kql.ts'
import { queryText } from './queries.ts'
import { selective } from '../engine/published.ts'
import { sigmaOnly } from './result.ts'
import { loadAttack, loadHunts, loadKnowledge, loadParts, loadPicks } from '../pipeline/knowledge.ts'
import { buildBehaviours, isTracked, summarize } from '../pipeline/ledger.ts'
import type { Site } from '../pipeline/publish.ts'
import { loadLedger, loadReports } from '../pipeline/store.ts'
import { countSigns, loadSigns } from '../pipeline/signs.ts'
import { loadNamed, loadNames } from '../pipeline/names.ts'
import { AREAS, loadNews } from '../pipeline/stories.ts'
import { agentGuide, huntFeed, todayJson } from './feeds.ts'
import { loadNormal, writeHunts } from './hunts.ts'
import { select } from './today.ts'
import { layout, markdown, NAV } from './html.ts'
import { escape } from './text.ts'
import { allPages, commandsIn, dossiersOf, storiesOf, storyDataOf, nowOf, queryFiles, collectPrograms, shippedHunts, slug, techniquesOf, whoOf, type SiteData } from './views.ts'

const DIST = 'dist'
const SCRIPTS = ['app', 'check', 'library', 'rules', 'list', 'toolbox', 'filter', 'logs', 'worker', 'ownrules', 'logging', 'triage', 'today', 'signs', 'build']

function feed(briefs: StoredBrief[], site: Site): string {
  const items = briefs.slice(0, 30).map(brief => {
    const url = `${site.url}/briefs/${brief.slug}/`
    return `<item><title>${escape(brief.title)}</title><link>${url}</link><guid>${url}</guid><pubDate>${new Date(`${brief.date}T06:00:00Z`).toUTCString()}</pubDate><description>${escape(brief.description)}</description><content:encoded><![CDATA[${markdown(brief.body).replaceAll(']]>', ']]]]><![CDATA[>')}]]></content:encoded></item>`
  })
  return `<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel><title>${escape(site.name)}</title><link>${site.url}/</link><description>${escape(site.tagline)}</description><language>en</language>
${items.join('\n')}
</channel></rss>
`
}

/** What the search box looks through, besides the commands. */
function searchIndex(data: SiteData) {
  const { hunts, programs, attack, rules, reports } = data
  const covered = new Set(rules.flatMap(rule => rule.techniques.map(id => id.slice(0, 5))))
  return [
    ...NAV.flatMap(([, items]) => items.map(([href, title]) => ({ group: 'Pages', title, hint: '', href }))),
    ...Object.entries(hunts).map(([id, hunt]) => ({ group: 'Hunts', title: hunt.title, hint: hunt.question, href: `hunts/${id}/` })),
    ...[...whoOf(data).values()].map(who => ({ group: 'Groups and malware', title: who.name, hint: who.entry?.also?.slice(0, 6).join(', ') ?? '', href: `who/${who.slug}/` })),
    ...[...programs.values()].map(({ name, items }) => ({ group: 'Attacker tools', title: name, hint: `${items.length} commands`, href: `programs/${slug(name)}/` })),
    ...Object.entries(attack.techniques).filter(([id]) => covered.has(id)).map(([id, { name }]) => ({ group: 'ATT&CK', title: `${id} ${name}`, hint: '', href: `techniques/${id}/` })),
    ...storiesOf(data).items.filter(item => item.story.published >= new Date(Date.parse(data.news.updated) - 90 * 86_400_000).toISOString().slice(0, 10)).map(item => ({ group: 'News', title: plainTypography(item.story.title), hint: [item.story.sourceName, ...offers(item).map(offer => offer.text)].join(', '), href: item.path })),
    ...reports.map(report => ({ group: 'Reports', title: plainTypography(report.title), hint: report.sourceName, href: `reports/${report.id}/` })),
  ]
}

/** Rule counts as a layer for MITRE's ATT&CK Navigator. */
function navigator({ attack, rules }: SiteData) {
  const score = new Map<string, number>()
  for (const rule of rules) for (const id of rule.techniques) score.set(id, (score.get(id) ?? 0) + 1)
  return {
    name: 'Public Sigma rules', domain: 'enterprise-attack', versions: { attack: attack.version.split('.')[0], navigator: '5.1.0', layer: '4.5' },
    description: 'Public Sigma rules per technique, for process, script, file, registry and pipe events. Compiled by HuntDeck.',
    techniques: [...score].filter(([id]) => attack.techniques[id]).map(([techniqueID, n]) => ({ techniqueID, score: n })),
    gradient: { colors: ['#e3eef2', '#0a6a8c'], minValue: 1, maxValue: 60 },
  }
}

/** The techniques that recent reports name, as a layer. */
function navigatorNow(data: SiteData) {
  const { rows, recent } = nowOf(data)
  return {
    name: 'Named in recent threat reports', domain: 'enterprise-attack', versions: { attack: data.attack.version.split('.')[0], navigator: '5.1.0', layer: '4.5' },
    description: `Techniques that at least three of ${recent} public threat reports named in the 30 days before ${data.news.updated}. Compiled by HuntDeck.`,
    techniques: rows.map(({ id, reports, earlier, trend }) => ({ techniqueID: id, score: reports.length, comment: `${reports.length} reports, ${earlier} in the 60 days before${trend ? `, ${trend === 'new' ? 'new' : 'growing'}` : ''}` })),
    gradient: { colors: ['#fde8df', '#c2410c'], minValue: 1, maxValue: Math.max(5, rows[0]?.reports.length ?? 0) },
  }
}

export async function buildSite(): Promise<void> {
  const [corpus, reports, briefs, ledger, knowledge, site, translations, attack, hunts, picks, texts, parts, extension, baseline, accuracy, news, sightings, normal, named, entries, starts] = await Promise.all([
    loadCorpus(), loadReports(), loadBriefs(), loadLedger(), loadKnowledge(),
    readFile('config/site.json', 'utf8').then(text => JSON.parse(text) as Site), loadTranslations(), loadAttack(), loadHunts(), loadPicks(),
    Promise.all(['guide', 'method', 'about', 'compare', 'connect'].map(async name => [name, await readFile(`content/pages/${name}.md`, 'utf8')] as const)).then(Object.fromEntries<string>), loadParts(),
    Promise.all(['manifest.json', 'background.js', 'icon-48.png', 'icon-128.png'].map(async name => ({ name, data: await readFile(`extension/${name}`) }))),
    readFile(BASELINE, 'utf8').then(text => JSON.parse(text) as Baseline), readFile(ACCURACY, 'utf8').then(text => JSON.parse(text) as Accuracy, () => undefined), loadNews(), loadSigns(), loadNormal(), loadNamed(), loadNames(), loadStarts(),
  ])
  const commit = corpus.commits.sigma!
  const rules = corpus.rules.map(rule => ({ ...rule, title: plainTypography(rule.title) }))
  const engine = new Engine(rules)
  const behaviours = [...buildBehaviours(reports, engine, corpus).values()]
  const tracked = behaviours.filter(b => isTracked(b.artifact)).sort(byInterest)
  const written = writeHunts(behaviours, normal)
  const stats = summarize(tracked, reports, rules.length)
  const microsoft = selective(corpus.microsoft, tracked.map(b => b.artifact))
  const queries = queriesFor(rules, translations)
  for (const rule of rules) if (!queries[rule.id]) sigmaOnly.add(rule.id)
  const library = tracked.map(b => ({
    id: b.id, url: `${site.url}/behaviors/${b.id}/`, kind: b.artifact.kind, platform: b.artifact.platform, program: b.artifact.program, text: b.artifact.raw,
    outcome: b.verdict.outcome, firstReported: b.firstReported, source: b.reports[0]!.sourceName, reports: b.reports.map(report => report.url), titles: b.reports.map(report => plainTypography(report.title)), techniques: techniquesOf(b),
    rules: b.verdict.hits.map(rule => ({ id: rule.id, title: rule.title, level: rule.level, author: rule.author, date: rule.date })),
  }))
  const notes = { ...knowledge.all, sigmaOnly: [...sigmaOnly] }
  const desk = openDesk({ rules: { commit, programs: corpus.programs, rules }, behaviors: library as DeskFiles['behaviors'], parts, microsoft: { queries: microsoft }, baseline, notes }, engine)
  const data: SiteData = {
    desk, baseline, accuracy, site, queries, microsoft, briefs, news, sightings, fresh: corpus.fresh, catalogue: corpus.catalogue, starts, named, entries, written, behaviours, tracked, reports, stats, rules, knowledge, attack, hunts, picks, commit, updated: ledger.updated,
    since: b => ledger.entries[b.key]?.since, programs: collectPrograms(tracked, knowledge),
  }

  await rm(DIST, { recursive: true, force: true })
  await Promise.all(['fonts', 'sample'].map(name => mkdir(path.join(DIST, name), { recursive: true })))
  // The policy forbids inline styles, so bar lengths are classes.
  const css = `${await readFile('web/style.css', 'utf8')}\n${Array.from({ length: 40 }, (_, i) => `.w${i + 1}{flex-grow:${i + 1}}`).join('')}\n`
  await build({
    entryPoints: SCRIPTS.map(name => `web/${name}.ts`), bundle: true, minify: true, format: 'esm', target: 'es2022',
    outdir: DIST, logLevel: 'warning',
  })
  const book = storiesOf(data)
  const shown = new Map(await Promise.all([...book.microsoft].map(async ([file, rule]) => [file, await microsoftQuery(rule)] as const)))
  const pages = allPages(data, texts)
  const repeated = pages.find((page, i) => pages.findIndex(other => other.path === page.path) !== i)
  if (repeated) throw new Error(`two pages share the address ${repeated.path}`)
  const stories = select({ news, reports, commandsOf: report => commandsIn(report, data) }).all
  const today = todayJson(stories, book.of, news, site, named)
  const api: Record<string, unknown> = {
    today,
    hunts: shippedHunts(data),
    signs: sightings.filter(item => countSigns(item.signs)).map(({ id, title, sourceName, published, signs }) => ({ id, title: plainTypography(title), source: sourceName, date: published, signs })),
    'navigator-now': navigatorNow(data),
    stats: { updated: ledger.updated, commits: corpus.commits, ...stats },
    rules: { commit, programs: corpus.programs, rules },
    notes,
    microsoft: { commit: corpus.commits.microsoft, license: 'MIT, (c) Microsoft Corporation', queries: microsoft },
    parts: desk.parts,
    baseline,
    accuracy: accuracy ?? {},
    index: searchIndex(data),
    navigator: navigator(data),
    kql: {
      commit, translatedBy: 'pySigma with the Kusto backend, Microsoft XDR pipeline',
      rules: queries,
    },
    behaviors: library,
  }
  const json = Object.fromEntries(Object.entries(api).map(([name, value]) => [name, JSON.stringify(value)]))
  const theme = await readFile('web/theme.js', 'utf8')
  const scripts = await Promise.all(SCRIPTS.map(name => readFile(path.join(DIST, `${name}.js`), 'utf8')))
  // The data is part of the version, so an open page never mixes two days.
  const assets = createHash('sha256').update([css, theme, ...scripts, ...Object.values(json)].join('')).digest('hex').slice(0, 10)

  // Rules and their queries have to name what they look for. Everything else is made safe to read.
  const names = (text: string): string[] => text.match(/[\w-]+(?:\.[\w-]+)+/g) ?? []
  const shield = new Shield(behaviours.map(b => b.artifact.raw), sightings.flatMap(item => [...item.signs.ip ?? [], ...item.signs.domain ?? []]),
    [new URL(site.url).hostname, 'attack.mitre.org', 'nvd.nist.gov', ...[...new Set([...reports, ...news.stories, ...sightings].map(item => siteOf(new URL(item.url).hostname)))]],
    [...[...written.of.values()].flatMap(hunt => hunt.all.flatMap(names)), ...Object.values(queries).flatMap(query => names(query.kql.toLowerCase())), ...[...shown.values()].flatMap(query => names(query.toLowerCase()))])
  const write = async (file: string, text: string | Buffer): Promise<void> => {
    const body = typeof text === 'string' && /\.(?:html|md|xml|txt|json)$/.test(file) && !/^api\/(?:rules|kql|microsoft|parts|baseline|notes)\.json$/.test(file) ? shield.clean(text) : text
    const target = path.join(DIST, file)
    await mkdir(path.dirname(target), { recursive: true })
    await writeFile(target, body)
  }
  await Promise.all(pages.map(page => write(page.path.endsWith('.html') ? page.path : `${page.path}index.html`, layout(page, site, assets))))
  await Promise.all([
    ...Object.entries(queries).map(([id, query]) => write(`kql/${id}.kql`, `${queryText(query, commit)}\n`)),
    ...queryFiles(data).map(file => write(file.path, file.text)),
    ...[...shown].map(([file, query]) => { const rule = book.microsoft.get(file)!; return write(`kql/${file}.kql`, `// ${rule.title}\n// (c) Microsoft Corporation and contributors, MIT License\n// Source: ${rule.url}\n// Written for Microsoft Sentinel. HuntDeck has not run it.\n${query}\n`) }),
    ...book.items.map(item => write(`${item.path}hunt.md`, storyNotes(item, storyDataOf(data), shown))),
    write('style.css', css),
    write('theme.js', theme),
    copyFile('content/proxylogon.jsonl', path.join(DIST, 'sample/proxylogon.jsonl')),
    write('huntdeck-extension.zip', zip(extension)),
    write('feed.xml', feed(briefs, site)),
    write('hunts.xml', huntFeed(today, site)),
    ...AREAS.map(area => write(`hunts-${area.toLowerCase().replace(/\W+/g, '-')}.xml`, huntFeed(today, site, area))),
    write('llms.txt', agentGuide(site)),
    ...[...dossiersOf(data)].map(([id, item]) => write(`reports/${id}/hunt.md`, item.notes)),
    ...(site.indexNow ? [write(`${site.indexNow}.txt`, site.indexNow)] : []),
    write('security.txt', `Contact: ${site.repository}/security/advisories/new\nExpires: ${new Date(Date.now() + 180 * 86_400_000).toISOString().slice(0, 10)}T00:00:00Z\nPreferred-Languages: en\nCanonical: ${site.url}/security.txt\nPolicy: ${site.repository}/blob/main/SECURITY.md\n`),
    write('robots.txt', `User-agent: *\nAllow: /\nSitemap: ${site.url}/sitemap.xml\n`),
    write('sitemap.xml', `<?xml version="1.0" encoding="utf-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${pages.filter(page => page.path !== '404.html' && !page.redirect && !page.quiet).map(page => `<url><loc>${site.url}/${page.path}</loc></url>`).join('')}</urlset>\n`),
    ...Object.entries(json).map(([name, text]) => write(`api/${name}.json`, text)),
    copyFile('web/favicon.svg', path.join(DIST, 'favicon.svg')),
    copyFile('web/social.png', path.join(DIST, 'social.png')),
    // The previous HuntDeck installed a caching worker. This one removes it.
    copyFile('node_modules/@fontsource-variable/schibsted-grotesk/files/schibsted-grotesk-latin-wght-normal.woff2', path.join(DIST, 'fonts/schibsted.woff2')),
    copyFile('node_modules/@fontsource-variable/spline-sans-mono/files/spline-sans-mono-latin-wght-normal.woff2', path.join(DIST, 'fonts/spline-mono.woff2')),
  ])
  console.log(`site: ${pages.length} pages, ${tracked.length} commands, ${briefs.length} briefs, ${written.of.size} hunts`)
  if (written.failed.length) console.log(`left out ${written.failed.length} hunts that do not find their own command`)
}
