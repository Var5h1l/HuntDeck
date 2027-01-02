import { readFile, writeFile } from 'node:fs/promises'
import { defangHost, OWNED, SHARED } from '../hosts.ts'
import type { Clues } from './clues.ts'
import { daysBetween } from './ledger.ts'

export const SIGN_KINDS = ['ip', 'domain', 'url', 'sha256', 'sha1', 'md5'] as const
export type SignKind = typeof SIGN_KINDS[number]

/** Network addresses and file hashes that one report names. Addresses are stored defanged. */
export interface Sighting {
  /** The address of its page, `reports/<id>/`. */
  id: string
  url: string
  source: string
  sourceName: string
  title: string
  published: string
  cves: string[]
  techniques: string[]
  signs: Partial<Record<SignKind, string[]>>
  /** Files, packages, web paths and user agents that it sets in code type. */
  clues?: Clues
  /** Commands it gives readers to see whether they were hit. */
  checks?: string[]
}

const FILE = 'data/signs.json'
/** An address changes hands, so an old one says little. */
export const SIGNS_DAYS = 180
/** A report with more than this links to a list of its own. */
const MOST = 250

/** Undoes the brackets that keep an address from being clicked. */
export const refang = (text: string): string => text
  .replace(/[[({]\s*(?:\.|dot)\s*[\])}]/gi, '.').replace(/\[(:|:\/\/|\/)\]/g, '$1').replace(/^h(?:xx|tt|\*\*)p/i, 'http').replace(/^fxp/i, 'ftp')

/** An address can carry a second one, such as a page that forwards. */
export const defang = (text: string): string => (/^[a-z]+:\/\//i.test(text)
  ? text.replace(/\b(https?|ftp|wss?|tcp|udp):\/\/([^/\s?#&]+)/gi, (_, scheme: string, host: string) => `${scheme.replace(/^http/i, 'hxxp')}://${defangHost(host)}`) : defangHost(text))

/** File endings that also look like the end of a domain. */
const FILE_ENDING = /\.(?:exe|dll|sys|ps1|psm1|vbs|vbe|js|jse|jar|bat|cmd|lnk|hta|zip|rar|gz|iso|img|msi|doc|docx|docm|xls|xlsx|xlsm|pdf|txt|log|php|asp|aspx|ashx|jsp|html?|json|xml|csv|png|jpe?g|gif|svg|css|py|pl|rs|md|so|bin|dat|tmp|cfg|conf|config|ini|plist|dylib|elf|yml|yaml|scr|com\.exe|local|internal|lan|corp|test|example|invalid)$/i

const isPublicAddress = (ip: string): boolean => {
  const parts = ip.split('.').map(Number)
  const [a = 0, b = 0, c = 0] = parts
  if (parts.length !== 4 || parts.some(part => !Number.isInteger(part) || part > 255)) return false
  return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168)
    // Addresses that manuals use, and the resolvers everyone asks.
    || (a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113) || /^(?:8\.8\.[84]\.[84]|1\.[01]\.[01]\.1|9\.9\.9\.9)$/.test(ip))
}

const HOST = /^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,24}$/i

/**
 * Reads the indicators of an article. An address counts only when its writer
 * defanged it: that is how publishers mark what is hostile, and it keeps every
 * reference and vendor link out. Hashes need no such mark.
 */
export function signsIn(text: string, own = ''): Sighting['signs'] {
  const found: Record<SignKind, Set<string>> = { ip: new Set(), domain: new Set(), url: new Set(), sha256: new Set(), sha1: new Set(), md5: new Set() }
  for (const [token] of text.matchAll(/[^\s"'<>|,;\u2018-\u201d]*(?:[[({]\s?(?:\.|dot)\s?[\])}]|\[:(?:\/\/)?\]|\bhxxps?:)[^\s"'<>|,;\u2018-\u201d]*/gi)) {
    const clean = refang(token.replace(/^[^\w[]+/, '')).replace(/[).\]}:*`]+$/, '').replace(/^(https?:\/\/)\[?/i, '$1')
    const [, scheme = '', rest = ''] = /^((?:https?|ftp|wss?|tcp|udp):\/\/)?(.*)$/i.exec(clean) ?? []
    const [, host = '', path = ''] = /^(?:[^/@\s]*@)?([^/:?#\s]+)(?::\d+)?(.*)$/.exec(rest) ?? []
    const name = host.toLowerCase().replace(/^\*\./, '')
    const isAddress = /^\d+(?:\.\d+){3}$/.test(name)
    if (isAddress ? !isPublicAddress(name) : !HOST.test(name) || FILE_ENDING.test(name) || (own && name.endsWith(own))) continue
    // An e-mail address names a sender and not a server.
    if (/^[^/\s]+@/.test(rest) && !scheme) continue
    if (isAddress) found.ip.add(name)
    else if (!SHARED.has(name) && !OWNED.test(name)) found.domain.add(name)
    if (/^\/[^\s]{2,}/.test(path) && clean.length < 300 && !/[…[\]<>{}*]|\.\.\.|%s|XXX|\/bot\d+/.test(path) && !/[?&=]$/.test(path)) found.url.add(`${scheme || 'http://'}${host.toLowerCase()}${/:\d+/.exec(rest.slice(0, host.length + 7))?.[0] ?? ''}${path}`)
  }
  for (const [hash] of text.matchAll(/(?<![\w/=+.-])[a-f0-9]{64}(?![\w/=+])/gi)) found.sha256.add(hash.toLowerCase())
  // Shorter ones are also commits and keys, so the article has to say what they are.
  if (/\bsha-?1\b/i.test(text)) for (const [hash] of text.matchAll(/(?<![\w/=+.-])[a-f0-9]{40}(?![\w/=+])/gi)) found.sha1.add(hash.toLowerCase())
  if (/\bmd5\b/i.test(text)) for (const [hash] of text.matchAll(/(?<![\w/=+.-])[a-f0-9]{32}(?![\w/=+])/gi)) found.md5.add(hash.toLowerCase())
  const useful = (value: string): boolean => !/^(.)\1+$/.test(value) && !/^(?:e3b0c44298fc1c14|da39a3ee5e6b4b0d|d41d8cd98f00b204)/.test(value)
  return Object.fromEntries(SIGN_KINDS.flatMap(kind => {
    const list = [...found[kind]].filter(useful).slice(0, MOST)
    return list.length ? [[kind, kind === 'ip' || kind === 'domain' || kind === 'url' ? list.map(defang) : list]] : []
  }))
}

export const countSigns = (signs: Sighting['signs']): number => Object.values(signs).reduce((sum, list) => sum + list.length, 0)

export async function loadSigns(): Promise<Sighting[]> {
  try { return JSON.parse(await readFile(FILE, 'utf8')) as Sighting[] } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw error
  }
}

export function mergeSigns(known: Sighting[], found: Sighting[], today: string): Sighting[] {
  const all = new Map([...known, ...found].map(item => [item.url, item]))
  return [...all.values()].filter(item => daysBetween(item.published, today) <= SIGNS_DAYS)
    .sort((a, b) => b.published.localeCompare(a.published) || a.id.localeCompare(b.id))
}

/** One line per report, so a change is easy to read. */
export const saveSigns = (all: Sighting[]): Promise<void> => writeFile(FILE, `[\n${all.map(item => JSON.stringify(item)).join(',\n')}\n]\n`)
