import { readFile, writeFile } from 'node:fs/promises'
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
}

const FILE = 'data/signs.json'
/** An address changes hands, so an old one says little. */
export const SIGNS_DAYS = 180
/** A report with more than this links to a list of its own. */
const MOST = 250

/** Undoes the brackets that keep an address from being clicked. */
export const refang = (text: string): string => text
  .replace(/[[({]\s*(?:\.|dot)\s*[\])}]/gi, '.').replace(/\[(:|:\/\/|\/)\]/g, '$1').replace(/^h(?:xx|tt|\*\*)p/i, 'http').replace(/^fxp/i, 'ftp')

export const defang = (text: string): string => text.replace(/^http/i, 'hxxp').replace(/^([a-z]+:\/\/)?([^/]+)/i, (_, scheme: string = '', host: string) => `${scheme}${host.replaceAll('.', '[.]')}`)

/** File endings that also look like the end of a domain. */
const FILE_ENDING = /\.(?:exe|dll|sys|ps1|psm1|vbs|vbe|js|jse|jar|bat|cmd|lnk|hta|zip|rar|gz|iso|img|msi|doc|docx|docm|xls|xlsx|xlsm|pdf|txt|log|php|asp|aspx|ashx|jsp|html?|json|xml|csv|png|jpe?g|gif|svg|css|py|pl|rs|md|so|bin|dat|tmp|cfg|conf|ini|plist|dylib|elf|yml|yaml|scr|com\.exe|local|internal|lan|corp|test|example|invalid)$/i

/** Services that everyone uses. Their name alone is no sign of an attack, a page on them may be. */
const SHARED = new Set(`github.com raw.githubusercontent.com gist.github.com gist.githubusercontent.com githubusercontent.com api.github.com codeload.github.com objects.githubusercontent.com
gitlab.com bitbucket.org google.com www.google.com drive.google.com docs.google.com sites.google.com storage.googleapis.com googleapis.com www.googleapis.com gmail.com microsoft.com www.microsoft.com learn.microsoft.com
login.microsoftonline.com microsoftonline.com graph.microsoft.com live.com login.live.com outlook.com office.com office365.com sharepoint.com onedrive.live.com windows.net blob.core.windows.net azurewebsites.net azureedge.net
telegram.org api.telegram.org t.me telegra.ph discord.com discord.gg cdn.discordapp.com discordapp.com slack.com hooks.slack.com pastebin.com rentry.co rentry.org dropbox.com www.dropbox.com dl.dropboxusercontent.com
cloudflare.com workers.dev pages.dev trycloudflare.com cloudflare-dns.com ngrok.io ngrok.com ngrok-free.app vercel.app netlify.app herokuapp.com firebaseapp.com web.app amazonaws.com s3.amazonaws.com cloudfront.net
api.ipify.org ipify.org ipinfo.io ip-api.com icanhazip.com ifconfig.me checkip.amazonaws.com ident.me myip.opendns.com npmjs.com registry.npmjs.org npmjs.org pypi.org files.pythonhosted.org rubygems.org nuget.org
transfer.sh file.io gofile.io mega.nz mega.co.nz mega.io anonfiles.com catbox.moe files.catbox.moe temp.sh bashupload.com wetransfer.com youtube.com www.youtube.com x.com twitter.com facebook.com linkedin.com www.linkedin.com reddit.com steamcommunity.com
virustotal.com www.virustotal.com anydesk.com teamviewer.com screenconnect.com connectwise.com notion.so notion.site medium.com wordpress.com blogspot.com apple.com icloud.com zoom.us adobe.com mozilla.org python.org nodejs.org openai.com api.openai.com anthropic.com claude.ai huggingface.co docker.com hub.docker.com
wa.me qurl.sh filebin.net tmpfiles.org dnslog.cn myexternalip.com api.iplocation.net iplocation.net sslip.io nip.io pythonanywhere.com pipedream.net r2.dev github.io cracked.to webhook.site requestbin.net oast.fun oast.pro oast.live interact.sh burpcollaborator.net localhost.run serveo.net bit.ly tinyurl.com tailscale.com localtonet.com example.com`.split(/\s+/))

/** Companies whose every name is theirs. Customers do not get one of these. */
const OWNED = /(?:^|\.)(?:microsoft|windows|windowsupdate|office|office365|live|google|github|apple|icloud|adobe|mozilla|cloudflare|wasabisys|gitee|telegram|virustotal|linkedin|facebook|whatsapp)\.(?:com|org|me)$/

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
