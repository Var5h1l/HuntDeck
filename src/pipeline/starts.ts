import { readFile } from 'node:fs/promises'
import { parse } from 'yaml'
import type { PublicRule } from './corpus.ts'
import type { Ranked, Story } from './stories.ts'

/** Where to start for one kind of attack. Written by hand in `knowledge/starts.yml`. */
export interface Start { id: string; title: string; match: string; not?: string; why: string; logs: string[]; look: string[]; rules?: string[]; guides?: string[] }

export const loadStarts = async (): Promise<Start[]> =>
  Object.entries(parse(await readFile('knowledge/starts.yml', 'utf8')) as Record<string, Omit<Start, 'id'>>).map(([id, start]) => ({ id, ...start }))

/** The kinds of attack that a story is about, the one from the headline first. An opinion piece or a court case has none. */
export function startsFor(story: Pick<Ranked, 'title' | 'summary' | 'kind' | 'useful'>, starts: readonly Start[]): Start[] {
  if (story.kind === 'law' || story.kind === 'other') return []
  const real = story.useful && story.kind !== 'research'
  const found = starts.flatMap(start => {
    if (start.not && new RegExp(start.not, 'i').test(story.title)) return []
    const match = new RegExp(start.match, 'i')
    return match.test(story.title) ? [{ start, far: 0 }] : real && match.test(story.summary) ? [{ start, far: 1 }] : []
  })
  const all = found.sort((a, b) => a.far - b.far).map(({ start }) => start)
  // The last entry is for stories that fit nothing else.
  return (all.length > 1 ? all.filter(start => start.id !== 'intrusion') : all).slice(0, 2)
}

export interface FoundRule { rule: PublicRule; why: string }

/** Rules about a product's own state, and not about an attack. */
const UPKEEP = /connector|health|offline|firmware|failing to|data freshness|licen[cs]e|ingest(?:ion|ed)|heartbeat|\bagent (?:errors|handler)|update (?:failed|available)|\bstatus\b/i
/** Written like a product, and still too wide to connect a headline with a rule. */
const WIDE = new Set(`github gitlab microsoft oauth json jsonrpc ddos ipv4 ipv6 dnssec vmware nvidia openai chatgpt macos ipados iphone iphones ipad cisa dhcp https http html ldap smtp pypi npm
javascript typescript nodejs powershell linkedin youtube whatsapp paypal virustotal crowdstrike mitre openssh iocs infosec cybersecurity devops saas linux windows android
sophoslabs securityweek bleepingcomputer helpnetsecurity socradar vulncheck safedep stepsecurity jfrog urls apis llms rats apts cves cvss cvssv3 stix taxii splunk elastic sentinel graphql owasp nist`.split(/\s+/))

/**
 * In a headline every word has a capital, so that says nothing. A capital or a
 * digit inside a word does, as in PaperCut, vCenter, React2Shell or QEMU.
 */
const PRODUCT = /(?<![\w.@/-])(?=[\w]{4,})(?:[a-z]+[A-Z]\w*|[A-Z]\w*[a-z]\w*[A-Z]\w*|[A-Z][a-z]+\d+[A-Z]\w*|[A-Z]{4,}\d*)(?![\w.@/])/g

/** Words in a headline that are written like a product. */
export const productsIn = (title: string): string[] => (title.match(PRODUCT) ?? []).filter(word => word.length > 3 && !WIDE.has(word.toLowerCase()) && !WIDE.has(word.toLowerCase().replace(/s$/, '')))

/** Looks up published rules by the flaw, the malware and the product that a story names. Only whole words in a title count. */
export class RuleFinder {
  readonly #byCve = new Map<string, PublicRule[]>()
  readonly #byWord = new Map<string, PublicRule[]>()
  readonly #byTitle = new Map<string, PublicRule>()

  constructor(catalogue: readonly PublicRule[]) {
    const order = { Sigma: 0, Microsoft: 1, Elastic: 2, Splunk: 3 }
    for (const rule of [...catalogue].sort((a, b) => order[a.source] - order[b.source])) {
      if (!this.#byTitle.has(rule.title)) this.#byTitle.set(rule.title, rule)
      if (UPKEEP.test(rule.title)) continue
      for (const cve of rule.cves) push(this.#byCve, cve, rule)
      for (const word of new Set(rule.title.toLowerCase().match(/[a-z][\w]{2,}/g) ?? [])) push(this.#byWord, word, rule)
    }
  }

  titled(titles: readonly string[] = []): PublicRule[] { return titles.flatMap(title => this.#byTitle.get(title) ?? []) }

  /** Every word of a name has to be in the title, in this order. */
  #named(name: string): PublicRule[] {
    const first = name.toLowerCase().match(/[a-z][\w]{2,}/)?.[0]
    if (!first) return []
    const whole = new RegExp(`(?<![\\w])${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w])`, 'i')
    return (this.#byWord.get(first) ?? []).filter(rule => whole.test(rule.title))
  }

  /** `names` are groups, malware and tools. `products` come from the CISA list. */
  find(stories: readonly Pick<Story, 'title' | 'cves'>[], names: readonly string[], products: readonly string[] = [], most = 10): FoundRule[] {
    const out = new Map<string, FoundRule>()
    const add = (rules: readonly PublicRule[], why: string, limit: number): void => { for (const rule of rules.slice(0, limit)) if (!out.has(rule.url)) out.set(rule.url, { rule, why }) }
    for (const cve of new Set(stories.flatMap(story => story.cves))) add(this.#byCve.get(cve) ?? [], `Names ${cve}`, 6)
    for (const name of names) if (name.length > 3 && !WIDE.has(name.toLowerCase())) add(this.#named(name), `About ${name}`, 4)
    for (const word of new Set([...products, ...stories.flatMap(story => productsIn(story.title))])) {
      if (word.length < 4 || WIDE.has(word.toLowerCase())) continue
      const rules = this.#named(word)
      // A name in many titles is a platform, and its rules are about everything on it.
      if (rules.length && rules.length <= 40) add(rules, `About ${word}`, 5)
    }
    return [...out.values()].slice(0, most)
  }
}
const push = <T>(map: Map<string, T[]>, key: string, value: T): void => { const list = map.get(key); if (list) list.push(value); else map.set(key, [value]) }
