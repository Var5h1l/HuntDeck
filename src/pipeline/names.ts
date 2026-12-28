import { readFile, writeFile } from 'node:fs/promises'

export type NameKind = 'group' | 'malware' | 'tool'

/** One group, malware or tool that MITRE ATT&CK describes. */
export interface Entry { id: string; kind: NameKind; name: string; also?: string[]; about: string; techniques: string[] }

/** Who or what a report is about, by the name the page uses. */
export interface Named { name: string; kind: NameKind; /** Its entry in ATT&CK, when there is one. */ id?: string }

export const loadNames = async (): Promise<Entry[]> => JSON.parse(await readFile('knowledge/names.json', 'utf8')) as Entry[]

/** Names that are also plain words. They count only beside a word that says what they are. */
const PLAIN = new Set(`Anchor Apostle Armageddon Aurora Avenger Axiom Bazar Buckeye Bumblebee Cannon Carbon Chaos Chimera Chaes Cicada Cleaver Cloud Cobalt Covenant Crimson Crutch Cuba Disco Donut Elise Embargo Emissary Empire
Epic Equation Expand Explosive Flame Flamer Gazer Havoc Hildegard Inception James Kessel Kevin Komplex Krypton Leviathan Lucifer Lurid Machete Mafalda Mango Mantis Maze Meteor Milan Mirage Mori Mosquito Mythic Nebulae Net
Ninja Octopus Orz Out1 Page Pandora Parisite Patchwork Phosphorus Play PLAY Pony Prestige Proton Raindrop Ramsay Rancor Reaper Reaver Responder Rover Royal Ruler Samurai Sardonic Scorpion Shark Silence Skidmap Snake Solar
Soldier Spark Spica Springtail Strider Swallowtail Thrip Tick Trinity Umbreon Whitefly Wiper ZINC Zinc RTM LV FRP TVT Honeybee Rocke Dok Group5 Inc Lazarus Hacking Naid Sliver Conti Medusa Hive Triton Anubis Impacket CrackMapExec Regin Page`.split(/\s+/)
  .filter(name => !/^(?:Sliver|Conti|Medusa|Triton|Regin|Impacket|CrackMapExec|Lazarus|Skidmap|Honeybee|Rocke)$/.test(name)))
const KIND_AFTER = '(?:ransomware|malware|stealer|infostealer|backdoor|rat|trojan|botnet|loader|wiper|spyware|rootkit|framework|implant|group|gang|operators?|affiliates?|actors?|campaign|c2|agent)'
const KIND_BEFORE = '(?:group|actor|gang|malware|ransomware|framework|known as|tracked as|dubbed|called)'

/** Groups that publishers number, and groups that Microsoft and CrowdStrike call after weather and animals. */
const CODED = /\b(?:Storm-\d{3,4}|UNC\d{3,5}|UAT-\d{3,5}|UAC-\d{4}|TA(?!00)\d{3,4}|TAG-\d{2,3}|FIN\d{1,2}|APT-?C?-?\d{1,3}|CL-(?:STA|CRI|UNK)-\d{4}|REF\d{4}|DEV-\d{4}|[A-Z][a-z]+ (?:Typhoon|Blizzard|Sleet|Sandstorm|Tempest|Tsunami|Cyclone|Manticore)|[A-Z]{3,} (?:SPIDER|PANDA|KITTEN|CHOLLIMA|BEAR|JACKAL|BUFFALO|LEOPARD))\b/g
/** Malware that says what it is: Remus Stealer, VenomRAT, Akira ransomware. */
const SPOKEN = /\b(?:([A-Z][A-Za-z0-9]*[a-z0-9](?:RAT|Stealer|Loader|Backdoor|Wiper|Locker)|[A-Z]{3,}RAT)|([A-Z][A-Za-z0-9]{2,})[ -](RAT|Stealer|Loader|[Rr]ansomware|[Bb]ackdoor|[Bb]otnet|[Rr]ootkit|Wiper|Locker))\b/g
/** Words that start a sentence or a headline before "ransomware" or "backdoor" and are no name. */
const NO_NAME = new Set(`the this that these those any new its their our each some other another first second third final main such custom android linux windows mac macos apple chinese russian iranian korean python powershell php java javascript node golang
rust net iis ssh http https dns tcp udp smb usb uefi rat iot ddos aws elf dll exe msi lnk sql wmi com rdp vpn pam lkm bpf xor aes rsa api cli ide npm vbs visual web remote reverse shell memory kernel fileless modular persistent malicious
bitlocker microsoft google cisco defender github telegram discord cve ioc edr xdr soc bash perl ruby lua delphi nim zig jscript vbscript batch swift kotlin electron pyinstaller nsis nuitka autoit typhoon blizzard sleet stage hello cyber
bootloader downloader preloader shellcodeloader classloader moduleloader imageloader webloader pyloader dllloader infostealer ransomware malware backdoor stealer loader
applescript strike rmmproject claims trojan calibration wide unkn vba maas raas major fox huntress esxi p2p correlate vmware metasploit basta ipsum killer game xmrig mimic based style like class sophos kaspersky elastic mandiant crowdstrike sentinelone proofpoint unit talos phishing exploit`.split(/\s+/))

const escaped = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const times = (text: string, name: string): number => {
  const word = escaped(name)
  if (!PLAIN.has(name)) return [...text.matchAll(new RegExp(`(?<![\\w-])${word}(?![\\w]|-\\w)`, 'g'))].length
  return [...text.matchAll(new RegExp(`(?<![\\w-])${word}(?=['\u2019]s? |) ${KIND_AFTER}\\b|\\b${KIND_BEFORE} ["'\u201c]?${word}(?![\\w])`, 'g'))].length
}

/** The name the page has in its address. */
export const nameSlug = (name: string): string => name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')
const bare = (name: string): string => name.toLowerCase().replace(/[^a-z0-9]/g, '')

/** A name in passing says little, so it has to be in the headline or come back in the text. */
const LEAST = 3

export class Names {
  readonly #entries: Entry[]
  readonly #owner = new Map<string, Entry>()
  constructor(entries: Entry[]) {
    this.#entries = entries
    // A group and its malware often share one name: Akira, Play, INC Ransom. The group keeps it.
    const groups = new Map(entries.filter(entry => entry.kind === 'group').map(entry => [bare(entry.name).replace(/ransom(?:ware)?$/, ''), entry]))
    const home = (entry: Entry): Entry => (entry.kind === 'group' ? entry : [entry.name, ...entry.also ?? []].map(name => groups.get(bare(name).replace(/ransom(?:ware)?$/, ''))).find(Boolean) ?? entry)
    const own = (name: string, entry: Entry): void => { if (!this.#owner.has(bare(name))) this.#owner.set(bare(name), entry) }
    for (const entry of [...entries].sort((a, b) => Number(b.kind === 'group') - Number(a.kind === 'group'))) own(entry.name, home(entry))
    for (const entry of entries) for (const name of entry.also ?? []) if (!PLAIN.has(name)) own(name, home(entry))
  }

  /** The entry in ATT&CK behind a name or one of its other names. */
  find(name: string): Entry | undefined { return this.#owner.get(bare(name)) ?? this.#owner.get(`${bare(name)}ransom`) }

  /** Who and what an article is about, most often named first. */
  in(title: string, text: string): Named[] {
    const found = new Map<string, Named & { n: number }>()
    const add = (name: string, kind: NameKind, n: number, entry = this.find(name)): void => {
      const key = entry ? nameSlug(entry.name) : bare(name)
      const known = found.get(key) ?? found.get(bare(name.replace(/ \w+$/, '')))
      if (known) known.n = Math.max(known.n, n)
      else found.set(key, entry ? { name: entry.name, kind: entry.kind, id: entry.id, n } : { name, kind, n })
    }
    const all = `${title}\n${text}`
    for (const entry of this.#entries) {
      const n = Math.max(...[entry.name, ...(entry.also ?? []).filter(name => !PLAIN.has(name))].map(name => (all.includes(name) ? times(title, name) * LEAST + times(text, name) : 0)))
      if (n >= LEAST) add(entry.name, entry.kind, n, this.find(entry.name))
    }
    for (const name of new Set([...all.matchAll(CODED)].map(([name]) => name))) {
      const n = times(title, name) * LEAST + times(text, name)
      if (n >= LEAST) add(name, 'group', n)
    }
    const spoken = new Map<string, string>()
    for (const [, joined, before, after] of all.matchAll(SPOKEN)) {
      const word = joined ?? before!
      // "Akira Ransomware" is Akira, and "Shub Stealer" keeps its second word.
      spoken.set(word, joined || this.find(word) || /^(?:ransomware|backdoor|botnet|rootkit)$/i.test(after!) ? word : `${word} ${after}`)
    }
    for (const [word, name] of spoken) {
      if (NO_NAME.has(word.toLowerCase()) || PLAIN.has(word)) continue
      const n = times(text, word)
      // A word that the text also uses in lower case is an ordinary word that began a headline.
      if (n && n + times(title, word) * LEAST >= LEAST && !new RegExp(`(?<![\\w-])${word.toLowerCase()}(?![\\w-])`).test(text)) add(name, 'malware', n)
    }
    return [...found.values()].sort((a, b) => b.n - a.n || a.name.localeCompare(b.name)).slice(0, 12).map(({ n: _, ...item }) => item)
  }
}

const FILE = 'data/names.json'

/** Who and what each article is about, by its address. */
export type NamesByUrl = Map<string, Named[]>

export async function loadNamed(): Promise<NamesByUrl> {
  try { return new Map(Object.entries(JSON.parse(await readFile(FILE, 'utf8')) as Record<string, Named[]>)) } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return new Map()
    throw error
  }
}

/** One line per article, so a change is easy to read. */
export const saveNamed = (all: NamesByUrl): Promise<void> =>
  writeFile(FILE, `{\n${[...all].sort(([a], [b]) => a.localeCompare(b)).map(([url, names]) => `${JSON.stringify(url)}: ${JSON.stringify(names)}`).join(',\n')}\n}\n`)
