import { defangHost, OWNED, SHARED } from './hosts.ts'

/**
 * Commands and reports name addresses that serve malware. This keeps them from
 * working when a page, a feed or a file is read by a person, a chat or a program.
 */

/** Undoes `Shield` for the programs that compare commands with rules. */
export const asRun = (text: string): string => text.replace(/\bhxxp/gi, 'http').replace(/\bfxp:\/\//gi, 'ftp://').replaceAll('[.]', '.')

const isPrivate = (host: string): boolean => /^(?:127|10|0)\.|^192\.168\.|^169\.254\.|^172\.(?:1[6-9]|2\d|3[01])\.|^(?:192\.0\.2|198\.51\.100|203\.0\.113)\./.test(host)
/** An address in a command, and not a version number after a name or a folder. */
const ADDRESS = /(?<![\w.\\/-])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.-])/g
/** Public name servers, which everyone uses. */
const RESOLVER = /^(?:8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|9\.9\.9\.9)$/
const LINK = /\b(https?|ftp)(:(?:\/\/|\\\/\\\/))([^\s/\\"'`<>|?#,;&)]+)((?:\\?\/[^\s\\"'`<>|?#&]*)?)/gi

const bareHost = (authority: string): string => authority.replace(/^.*@/, '').replace(/:\d*$/, '').toLowerCase()

/** For a command that a page writes itself, where no list of hostile addresses is at hand. */
export const readOnly = (text: string): string => text.replace(LINK, (all: string, scheme: string, slashes: string, authority: string, page: string) =>
  (bareHost(authority).includes('.') && !isPrivate(bareHost(authority)) ? `${scheme.toLowerCase() === 'ftp' ? 'fxp' : scheme.replace(/tt/i, 'xx')}${slashes}${defangHost(authority)}${page}` : all))

export class Shield {
  readonly #hosts = new Set<string>()
  /** Pages on services that everyone uses. Only these pages are hostile. */
  readonly #pages = new Set<string>()
  /** Hosts that a query has to name. They stay readable without a scheme. */
  readonly #needed: Set<string>

  /** `trusted` holds the sites HuntDeck links to. They are never touched. */
  constructor(commands: Iterable<string>, addresses: Iterable<string>, trusted: Iterable<string>, needed: Iterable<string> = []) {
    const good = [...trusted]
    this.#needed = new Set(needed)
    const add = (host: string, page = ''): void => {
      if (!host.includes('.') || isPrivate(host) || good.some(site => host === site || host.endsWith(`.${site}`))) return
      if (SHARED.has(host) || OWNED.test(host)) { if (page.length > 3) this.#pages.add(`${host}${page}`) } else this.#hosts.add(host)
    }
    for (const address of addresses) add(asRun(address).toLowerCase())
    for (const command of commands) {
      for (const [, , , authority, page] of command.matchAll(LINK)) add(bareHost(authority!), page)
      for (const [address] of command.matchAll(ADDRESS)) if (!RESOLVER.test(address)) add(address)
    }
  }

  get size(): number { return this.#hosts.size + this.#pages.size }

  clean(text: string): string {
    return text
      .replace(LINK, (all: string, scheme: string, slashes: string, authority: string, page: string, at: number) => {
        const host = bareHost(authority)
        const hostile = this.#hosts.has(host) || (this.#pages.has(`${host}${page.replaceAll('\\/', '/')}`) && !/(?:href|src)="$/.test(text.slice(Math.max(0, at - 6), at)))
        return hostile ? `${scheme.toLowerCase() === 'ftp' ? 'fxp' : scheme.replace(/tt/i, 'xx')}${slashes}${defangHost(authority)}${page}` : all
      })
      .replace(/(?<![\w.%\]-])[\w-]+(?:\.[\w-]+)+(?![\w\]])/g, name => {
        const host = name.toLowerCase()
        return this.#hosts.has(host) && !this.#needed.has(host) ? defangHost(name) : name
      })
  }
}
