import type { Story } from './stories.ts'

/** What a story is about. The order is the order of the sections on the news page. */
export const KINDS = ['flaw', 'breach', 'campaign', 'law', 'research', 'other'] as const
export type Kind = typeof KINDS[number]

/** Several unrelated things in one post. It belongs to none of them. */
const ROUNDUP = /\brecap\b|\bround-?up\b|\bin other news\b|\bweek in review\b|\bin review\b|\bnewsletter\b|\bweekly\b|\bthreat intelligence report\b|\bthreatsday\b|\bweek in\b|\bmonth in\b|\bpatch tuesday\b|\btop \d+\b|\bpredictions?\b|\blooking (?:back|ahead)\b/i
export const isRoundup = (title: string): boolean => ROUNDUP.test(title) || title.split(', ').length > 4

const FLAW = /\bvulnerabilit(?:y|ies)\b|\bzero-?days?\b|\b0-?days?\b|\bflaws?\b|\bpatch(?:es|ed)?\b|\brce\b|\bremote code execution\b|\bexploit(?:s|ed|ation)?\b|\bauth(?:entication)? bypass\b|\bprivilege escalation\b|\bsql injection\b|\b\w+(?:shell|bleed)\b|\bpre-auth\b|\bcvss\b/i
const BREACH = /\bdata breach(?:es)?\b|\bbreach(?:ed|es)?\b|\bdata (?:leak|theft|exposure)\b|\bleak(?:s|ed)\b|\bstolen data\b|\bstole\b|\bcyber-?(?:attack|incident)s?\b|\bsecurity (?:breach|incident)\b|\bransomware attack\b|\bhacked\b|\bunauthori[sz]ed access\b|\boutage\b|\boffline\b|\bcompromised\b|\bincident\b|\bheist\b|\bhit by\b|\bhijacked\b|\bhackers hit\b|\$\d[\d.]* ?(?:million|billion|m|bn)\b.*\b(?:crypto|stolen|withdrawals)/i
/** Code that was tampered with. The victim is whoever installs it. */
const PACKAGE = /\bpypi\b|\bnpm\b|\bpackages?\b|\bci\b|\bworkflows?\b|\brepositor(?:y|ies)\b|\bmalicious \d|\bextensions?\b/i
/** Someone has to be the victim. Research about breaches in general is not one. */
const VICTIM = /\b(?:triggers?|confirms?|discloses?|warns?|says?|notif(?:y|ies)|suspends?|delays?|restores?|suffers?|hit|hits|affect(?:s|ing|ed)?|impact(?:s|ing|ed)?|expos(?:es|ed|ing)|customers?|users|patients|students|records|breached|hacked|stole|stolen|hijacked|offline|incident|compromised?)\b/i
const LAW = /\barrest(?:s|ed)?\b|\bindict(?:s|ed|ment)\b|\bsentenced\b|\bextradit|\bpleads?\b|\bpleaded\b|\bguilty\b|\bcharged\b|\bsanction(?:s|ed)?\b|\bseiz(?:es|ed|ure)\b|\btakedown\b|\bfbi\b|\bdoj\b|\beuropol\b|\binterpol\b|\bregulat(?:or|ion)s?\b|\blawsuits?\b|\bcourt\b|\bfined?\b|\bsenat(?:e|ors?)\b|\bcongress\b|\blegislation\b|\bprison\b|\bjail|\bban(?:s|ned)?\b/i
const CAMPAIGN = /\bcampaigns?\b|\bransomware\b|\bbackdoors?\b|\bstealers?\b|\binfostealers?\b|\bmalware\b|\bbotnets?\b|\btrojans?\b|\brats?\b|\bloaders?\b|\bwipers?\b|\bimplants?\b|\brootkits?\b|\bphish|\blures?\b|\bskimmers?\b|\bclickfix\b|\bapt[- ]?\d+\b|\b(?:storm|unc|uat|uac|ta|fin|cl)-?\d+\b|\bthreat (?:actors?|groups?)\b|\bhackers\b|\bespionage\b|\bmalicious\b|\bspyware\b|\bspy(?:ing)?\b|\btargets?\b|\bc2\b|\bscams?\b|\bmalvertising\b|\bworm\b|\bextortion\b|\bintrusions?\b|\bbreaks? into\b|\bcompromised?\b|\bsupply[- ]chain attack\b|\bbootkits?\b|\bhijack|\bci attack(?:er)?\b|\bstole\b/i

/**
 * Fixed words decide, the headline before the summary. A headline about a victim is
 * a breach even when it names the flaw that let the attackers in.
 */
export function kindOf({ title, summary, cves, exploited, press }: Pick<Story, 'title' | 'summary' | 'cves' | 'exploited' | 'press'>): Kind {
  const rest: Kind = press ? 'other' : 'research'
  if (isRoundup(title)) return rest
  if (LAW.test(title)) return 'law'
  if (/CVE-\d{4}-\d+/i.test(title)) return 'flaw'
  if (PACKAGE.test(title) && (CAMPAIGN.test(title) || BREACH.test(title))) return 'campaign'
  if (/\bzero-?days?\b/i.test(title) && !/\bbreach|\bstole/i.test(title)) return 'flaw'
  if (BREACH.test(title) && VICTIM.test(title)) return 'breach'
  if (FLAW.test(title) && !/\bcampaign\b|\bbackdoor\b/i.test(title)) return 'flaw'
  if (CAMPAIGN.test(title)) return 'campaign'
  if (cves.length || exploited.length) return 'flaw'
  const start = summary.slice(0, 200)
  if (BREACH.test(start) && /\b(?:confirmed|disclosed|warned|suffered|breached|was hit|stole|notif)/i.test(start)) return 'breach'
  if (CAMPAIGN.test(start)) return 'campaign'
  return rest
}

/** `Rogers's` and `Rogers` are one word. */
const stem = (word: string): string => (word.length > 3 ? word.replace(/'s$|s$/, '') : word)
const COMMON = new Set(`the a an of to in on for and with by from at as is are was were be been after over its it that this new how what why when your you we our has have had into via not can could may more than their his her
they them who will all up out about against using used uses use says said now two one three four five first last year week day days no off own under through while between during before most many some other
customer customers user users company companies people million billion affect affected affecting impact impacts impacting impacted expose exposes exposed steal steals stole stolen hit hits target targets targeted targeting patch patches patched fix fixes fixed urgent admin admins account accounts server servers code remote execution unauthenticated access update updates release releases released version versions malicious compromise compromised campaign ransomware stealer backdoor cyberattack cyberattacks zero-day zero-days information personal details bank critical abuse abuses abused deploy deploys deliver delivers unpatched internet public private lets let run runs way ways inside behind across find finds found
security cyber attack attacks attackers attacker hackers hacker data breach breaches threat threats malware vulnerability vulnerabilities flaw flaws critical exploited exploit exploits exploitation actively
confirms warns discloses report reports january february march april june july august september october november december`.split(/\s+/).map(stem))
/** Names that are in the news every week, so they say nothing about one event. */
const GIANTS = new Set('citrix vmware oracle adobe fortinet ivanti sonicwall endpoint endpoints microsoft windows google android chrome apple iphone ios macos cisco amazon aws azure github linux openai anthropic claude chatgpt gemini cloudflare crowdstrike cisa fbi'.split(' ').map(stem))
const tokens = (text: string): string[] => text.replaceAll('\u2019', "'").match(/[a-z0-9][a-z0-9.+'-]*[a-z0-9+]/gi) ?? []
const words = (text: string): Set<string> => new Set(tokens(text.toLowerCase()).map(stem).filter(word => word.length > 2 && !COMMON.has(word) && !/^\d+$/.test(word)))

/** Publishers tell the same event in other words. Two stories are one event when their headlines share enough rare words. */
export class Events {
  readonly #titles = new Map<string, Set<string>>()
  readonly #texts = new Map<string, Set<string>>()
  readonly #days = new Map<string, number>()
  readonly #rare = new Map<string, number>()
  /** Words that some story writes in small letters. They are not names. */
  readonly #plain = new Set<string>()
  readonly #seen = new Map<string, number[]>()

  /** `all` is every story on file. It tells how rare a word is: 1 for a word in one story, 0 for a word in all of them. */
  constructor(all: readonly Story[]) {
    const count = new Map<string, number>()
    for (const story of all) {
      const text = words(`${story.title} ${story.summary}`)
      this.#titles.set(story.url, words(story.title))
      this.#texts.set(story.url, text)
      this.#days.set(story.url, Date.parse(story.published) / 86_400_000)
      for (const word of tokens(`${story.title} ${story.summary}`)) if (word === word.toLowerCase()) this.#plain.add(stem(word))
      for (const word of text) {
        count.set(word, (count.get(word) ?? 0) + 1)
        this.#seen.set(word, [...this.#seen.get(word) ?? [], this.#days.get(story.url)!])
      }
    }
    const top = Math.log(Math.max(all.length, 100))
    for (const [word, n] of count) this.#rare.set(word, 1 - Math.log(n) / top)
  }

  /** A name that was in no other story of the weeks around it, such as a victim or a new flaw. */
  #isNew(word: string, day: number): boolean { return !this.#plain.has(word) && !GIANTS.has(word) && this.#seen.get(word)!.filter(other => Math.abs(other - day) > 7).length <= 1 }

  #sum(list: Iterable<string>): number { let sum = 0; for (const word of list) sum += this.#rare.get(word)!; return sum }

  same(a: Story, b: Story): boolean {
    if (isRoundup(a.title) || isRoundup(b.title)) return false
    if (a.cves.some(cve => b.cves.includes(cve))) return true
    const [titleA, titleB, textA, textB] = [this.#titles.get(a.url), this.#titles.get(b.url), this.#texts.get(a.url), this.#texts.get(b.url)]
    if (!titleA || !titleB || a.source === b.source || Math.abs(this.#days.get(a.url)! - this.#days.get(b.url)!) > 4) return false
    const both = [...titleA].filter(word => titleB.has(word))
    if (!both.length) return false
    const shared = new Set([...[...titleA].filter(word => textB!.has(word)), ...[...titleB].filter(word => textA!.has(word))])
    const rarest = Math.max(...both.map(word => this.#rare.get(word)!))
    const part = this.#sum(shared) / (Math.min(this.#sum(titleA), this.#sum(titleB)) || 1)
    if (both.length >= 2 && rarest >= .7 && this.#sum(shared) >= 2.2 && part >= .5) return true
    if (both.length >= 3 && this.#sum(both) >= 2 && part >= .5) return true
    // A new name in both headlines is enough, when both stories are about an attack or a flaw.
    const kinds = [kindOf(a), kindOf(b)]
    return part >= .25 && both.some(word => this.#isNew(word, this.#days.get(a.url)!)) && kinds.every(kind => ['breach', 'flaw', 'campaign'].includes(kind))
  }
}
