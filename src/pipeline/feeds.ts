import { XMLParser } from 'fast-xml-parser'
import { parseHTML } from 'linkedom'
import { readFile } from 'node:fs/promises'

export interface Source {
  id: string; name: string; feed: string; paged?: boolean
  /** Reads only the articles whose address contains this text. */
  only?: string
  /** Skips anything older, for feeds that carry years of posts. */
  since?: string
  /** A newspaper. Only its headline, teaser and link are used, and its articles are never opened. */
  press?: true
  /** Other sites that its articles live on. Anything else in the feed is dropped. */
  sites?: string[]
}

/** The part of a host name that one owner has: `www.example.co.uk` belongs to `example.co.uk`. */
export const siteOf = (host: string): string => { const parts = host.toLowerCase().split('.'); return parts.slice(parts.length > 2 && /^(?:ac|co|com|go|gov|ne|net|or|org)$/.test(parts.at(-2)!) ? -3 : -2).join('.') }

/** Someone who takes over a feed must not be able to send readers to a site of their own. */
export function isOwnArticle(url: string, source: Pick<Source, 'feed' | 'sites'>): boolean {
  if (!URL.canParse(url)) return false
  const { hostname, protocol, username, port } = new URL(url)
  return /^https?:$/.test(protocol) && !username && !port && [siteOf(new URL(source.feed).hostname), ...source.sites ?? []].some(site => hostname === site || hostname.endsWith(`.${site}`))
}

export interface FeedItem {
  source: string
  title: string
  url: string
  /** ISO date, day precision. */
  published: string
  summary: string
  /** Full article HTML when the feed carries it. */
  html: string
}

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@',
  parseTagValue: false,
  // Long articles are entity-heavy; the default expansion caps reject them.
  processEntities: { enabled: true, maxTotalExpansions: 5_000_000, maxExpandedLength: 50_000_000 },
  htmlEntities: true,
})

const value = (node: unknown): string => {
  if (node == null) return ''
  if (typeof node === 'object') return value((node as Record<string, unknown>)['#text'])
  return String(node)
}

/** Characters that hide text or turn its direction around. */
export const HIDDEN = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g

/** Some feeds escape twice and leave `&#;x26;#;39;` in the text. */
const unescapeTwice = (text: string): string => text
  .replace(/&#;?x26;/gi, '&').replace(/&?#;?(\d{2,4});/g, (_, code: string) => String.fromCharCode(Number(code)))

export function plainText(html: string): string {
  const { document } = parseHTML(`<!doctype html><html><body>${html}</body></html>`)
  return unescapeTwice(document.body.textContent ?? '').replace(HIDDEN, '').replace(/\s+/g, ' ').trim()
}

export const loadSources = async (): Promise<Source[]> =>
  JSON.parse(await readFile('config/sources.json', 'utf8')) as Source[]

/** A missing date often arrives as 1 January 1970. */
const EARLIEST = Date.UTC(2005, 0, 1)

/** Accepts RSS 2.0, RSS 1.0 and Atom. Items without a usable date are dropped. */
export function parseFeed(xml: string, source: string): FeedItem[] {
  if (/^\s*<(?:!doctype html|html)/i.test(xml)) throw new Error('the site answered with a web page')
  const root = parser.parse(xml)
  const channel = root.rss?.channel ?? root['rdf:RDF'] ?? root.feed
  if (!channel) throw new Error('not an RSS or Atom document')
  const items = [channel.item ?? root['rdf:RDF']?.item ?? channel.entry ?? []].flat() as Record<string, any>[]
  return items.flatMap(item => {
    const links = [item.link].flat()
    const url = value(links.find(link => link?.['@rel'] === 'alternate')?.['@href'] ?? links[0]?.['@href'] ?? links[0]).trim()
    const date = new Date(value(item.pubDate ?? item.published ?? item['dc:date'] ?? item.updated))
    if (!/^https?:\/\//.test(url) || !(date.getTime() > EARLIEST)) return []
    const summary = plainText(value(item.description ?? item.summary))
    return [{
      source,
      title: plainText(value(item.title)),
      url: url.replace(/[?#]utm_[^#]*$/, ''),
      published: date.toISOString().slice(0, 10),
      summary: summary.replace(/\s*The post .+ appeared first on .+$/, '').slice(0, 600),
      html: value(item['content:encoded'] ?? item.content ?? '') || value(item.description),
    }]
  })
}

const AGENT = process.env.HUNTDECK_USER_AGENT ?? 'Mozilla/5.0 (compatible; feed-reader/1.0)'

/** No feed or article is near this size. */
const LARGEST = 25_000_000

/** Only public web addresses. A redirect must not lead into the network of the machine that reads. */
export function isPublicUrl(url: string): boolean {
  if (!URL.canParse(url)) return false
  const { protocol, hostname, username } = new URL(url)
  return /^https?:$/.test(protocol) && !username && /\.[a-z][a-z0-9-]+$/i.test(hostname) && !/\.(?:local|localhost|internal|lan|home|corp|test|invalid)$/i.test(hostname)
}

export async function get(url: string, accept = 'application/rss+xml, application/atom+xml, text/html;q=0.9, */*;q=0.5'): Promise<string> {
  const signal = AbortSignal.timeout(30_000)
  let next = url
  for (let hop = 0; hop < 6; hop++) {
    if (!isPublicUrl(next)) throw new Error('the address leads outside the public web')
    const response = await fetch(next, { headers: { 'user-agent': AGENT, accept }, signal, redirect: 'manual' })
    const target = response.headers.get('location')
    if (response.status >= 300 && response.status < 400 && target) {
      await response.body?.cancel()
      next = new URL(target, next).href
      continue
    }
    if (!response.ok) { await response.body?.cancel(); throw new Error(`HTTP ${response.status}`) }
    const parts: Uint8Array[] = []
    let size = 0
    for await (const part of response.body ?? []) {
      size += (part as Uint8Array).length
      if (size > LARGEST) throw new Error('the answer is too large')
      parts.push(part as Uint8Array)
    }
    const type = /charset="?([\w-]+)/i.exec(response.headers.get('content-type') ?? '')?.[1] ?? 'utf-8'
    try { return new TextDecoder(type).decode(Buffer.concat(parts)) } catch { return Buffer.concat(parts).toString('utf8') }
  }
  throw new Error('too many redirects')
}

/** Picks the element that holds the article body on a page with navigation around it. */
export function articleHtml(page: string): string {
  const { document } = parseHTML(page)
  for (const node of document.querySelectorAll('script,style,nav,header,footer,aside,form,noscript,svg')) node.remove()
  const candidates = [...document.querySelectorAll(
    '[itemprop="articleBody"],.entry-content,.post-content,.article-content,.blog-content,.c-article__content,article,main',
  )]
  // Page builders label promo blocks and leave the article in a plain div, so a
  // container only counts when it holds most of the running text on the page.
  const prose = (root: { querySelectorAll(selector: string): Iterable<{ textContent: string | null }> }): number =>
    [...root.querySelectorAll('p,pre,li')].reduce((sum, node) => sum + (node.textContent?.length ?? 0), 0)
  const total = prose(document)
  const best = candidates.map(node => ({ node, size: prose(node) }))
    .filter(candidate => candidate.size >= total / 2)
    .sort((a, b) => b.size - a.size)[0]?.node
  return (best ?? document.body)?.innerHTML ?? ''
}
