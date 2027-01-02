import { eventsFor } from './events.ts'
import { barePlatform } from './programs.ts'
import { anchors, shape } from './shape.ts'
import type { Artifact, Platform } from './types.ts'

/**
 * Writes a hunt for something an attacker did: the program, and the few pieces
 * of text that stay the same when the attacker changes names and addresses.
 * One description becomes a query in four languages, so all say the same thing.
 */
export const LANGUAGES = { kql: 'KQL', sigma: 'Sigma', spl: 'Splunk', esql: 'ES|QL' } as const
export type Language = keyof typeof LANGUAGES

export interface Clause {
  kind: 'process' | 'registry' | 'file'
  platform: Platform
  /** File name of the program, lower case. Missing when the attacker made the name up. */
  program?: string
  /** Every one of them has to be there. Lower case. */
  all: string[]
}

export interface Hunted extends Clause {
  /** The text in the report that this finds. */
  raw: string
  /** Different commands from normal machines that it also finds. Missing when there is no such sample. */
  normal?: number
  /** Commands in other reports that it finds as well. */
  others: number
}

/** A process as the hunt sees it. */
export interface Seen { program: string; text: string; id?: string }

const matches = (clause: Pick<Clause, 'program' | 'all'>, { program, text }: Seen): boolean =>
  (!clause.program || clause.program === program) && clause.all.every(piece => text.includes(piece))

const baseName = (path: string): string => (path.split(/[\\/]/).pop() ?? '').toLowerCase()

/** Folders and words that say nothing by themselves. */
const COMMON = /^(?:[a-z]:)?\\?(?:windows|program files(?: \(x86\))?|programdata|users|temp|tmp|system32|syswow64|appdata|local|roaming|public|software|microsoft|currentversion|etc|usr|bin|var|dev|null|home|root|opt)?(?:\\(?:windows|temp|system32|syswow64|local|roaming|public|wbem|drivers|appdata|windowspowershell|v1\.0))*\\?(?:cmd|powershell|pwsh)?(?:\.exe)?$|^\/(?:etc|usr|bin|var|tmp|dev|home|opt|root)(?:\/(?:bin|tmp|null|local|sbin|shm))*$|^placeholder|\.{3}|\u2026/
/** Options in so many ordinary commands that they do not count as a reason to look. */
const WEAK = /^(?:reg_(?:dword|sz|binary|expand_sz|multi_sz)|\.?(?:ps1|bat|cmd|exe|dll|txt|log|tmp|vbs|js|py|sh)|-(?:file|command|noprofile|executionpolicy|windowstyle|noninteractive|nologo|sta|exec|output|help|version)|\/(?:quiet|force|all|create|delete|query|add)|bypass|hidden|unrestricted|remotesigned|true|false|null|none|start|stop|create|delete|query|process|service|user|group|domain|localgroup|config|system|administrators?|localhost|https?|path|value|name|type)$/
const isAscii = (text: string): boolean => /^[\x20-\x7e]+$/.test(text)

/** The processes that an artifact starts, the innermost last. */
export const processesOf = (artifact: Artifact): Seen[] => eventsFor(artifact).filter(event => event.category === 'process_creation')
  .map(event => ({ program: baseName(event.fields.Image![0]!.text), text: event.fields.CommandLine![0]!.text.toLowerCase() }))

function subsets(pieces: string[]): string[][] {
  const out: string[][] = []
  pieces.forEach((a, i) => { out.push([a]); pieces.slice(i + 1).forEach((b, j) => { out.push([a, b]); for (const c of pieces.slice(i + j + 2)) out.push([a, b, c]) }) })
  return out
}

export interface Field { normal: readonly Seen[]; attacks: readonly Seen[] }

/** The normal machines may not share more than this many different commands with a hunt. */
const NOISY = 4

function forProcess(artifact: Artifact, id: string, field: Field): Hunted | null {
  const { platform, raw } = artifact
  const shell = /^(?:cmd|powershell|pwsh|sh|bash|zsh|dash|sudo|nohup)(?:\.exe)?$/
  const all = processesOf(artifact)
  const seen = [...all].reverse().find(process => !shell.test(process.program)) ?? all[0]
  if (!seen) return null
  const written = seen.program.replace(/^\W+/, '')
  // A number or a shell word is no program.
  if (!/[a-z]{2}/.test(written.replace(/\.\w{2,4}$/, '')) || /^(?:exit|then|else|do|done|if|for|while|echo|cd|set|export)$/.test(written)) return null
  const bare = written.replace(/\.\w{2,4}$/, '')
  const program = /\*/.test(shape(written)) || !/^[\w.+-]+$/.test(written) || /placeholder/.test(written) ? undefined : written
  // What the report left out or made up splits a piece in two.
  const pieces = [...new Set(anchors(seen.text).flatMap(piece => piece.split(/\.{3,}|\u2026|\w*placeholder\w*|\[[^\]]*\]?|[{}<>^]+/)).map(piece => piece.replace(/^=+|[\\/:=.]+$/g, '')).filter(piece => piece.length > 2))].slice(0, 10).filter(piece => seen.text.includes(piece) && isAscii(piece) && !COMMON.test(piece) && !/^\d+$/.test(piece)
    && piece !== written && piece !== bare && !piece.endsWith(`\\${written}`) && !piece.endsWith(`/${written}`))
  const known = program !== undefined && barePlatform(bare, seen.text) !== null
  const length = (list: string[]): number => list.reduce((sum, piece) => sum + (WEAK.test(piece) ? 2 : piece.length), 0)
  // Text that short is in too many commands to mean anything.
  const enough = known ? 8 : 10
  const normal = platform === 'windows' ? field.normal.filter(other => !program || other.program === program) : undefined
  const attacks = field.attacks.filter(other => other.id !== id && (!program || other.program === program))
  const options = subsets(pieces).filter(list => length(list) >= enough).map(list => {
    const clause = { ...(program && { program }), all: list }
    return { list, noise: normal?.filter(other => matches(clause, other)).length ?? 0, others: new Set(attacks.filter(other => matches(clause, other)).map(other => other.id)).size }
  })
  const best = options.sort((a, b) => a.noise - b.noise || Math.min(b.others, 8) - Math.min(a.others, 8) || a.list.length - b.list.length || length(b.list) - length(a.list))[0]
  if (!best || best.noise > NOISY) return null
  return { kind: 'process', platform, ...(program && { program }), all: best.list, raw, others: best.others, ...(normal && { normal: best.noise }) }
}

/** Keys that Windows and ordinary programs write all day, or that attackers only read, which these logs do not show. */
const BUSY_KEY = /^(?:(?:software\\)?microsoft\\windows(?: nt)?\\currentversion(?:\\(?:run|runonce|windows|winlogon|group|image file execution options|uninstall|svchost|ubr|productid|policies\\system|internet settings|winevt\\channels|explorer\\uuid))?|control\\(?:session manager|terminal ?server|secureboot)|services\\system|software\\(?:classes\\clsid|microsoft\\(?:office|cryptography\\machineguid|identitycrl\\storedidentities)|google\\update\\clientstate))$|\\(?:installed components|services|classes|policies)$/

/** Files that every Windows has in its own folders. Seeing one there is no sign of anybody. */
const OWN_FILE = /^(?:advapi32|amsi|bcrypt|clipup|combase|comsvcs|crypt32|cryptbase|dbghelp|dllhost|finger|gdi32|gpupdate|iexplore|infdefaultinstall|kernel32|kernelbase|mobsync|monitor|msedge|msmpeng|msra|mscoree|msvcrt|netapi32|notepad|ntdll|ntoskrnl|ole32|oleaut32|onedrivesetup|printfilterpipelinesvc|rpcrt4|runonce|runtimebroker|samlib|searchindexer|sechost|secur32|securityhealthsystray|servermanager|shell32|shlwapi|smss|spoolsv|sspicli|systemsettingsadminflows|taskhostw|taskmgr|termsrv|tieringengineservice|tiworker|trustedinstaller|user32|userinit|vaultcli|wdfilter|wermgr|win32k|wininet|wininit|winver|wldap32|wmiprvse|ws2_32|wshom|wuauclt)\.\w{3}$/
const OWN_FOLDER = /(?:[\\/%](?:windows|winows|systemroot|windir)%?[\\/](?:system32|syswow64|winsxs|servicing)(?:[\\/](?:wbem|drivers|drivers[\\/]wd|dllcache))?|windows defender[\\/]platform[\\/][\d.-]+|program files(?: \(x86\))?[\\/]internet explorer|%programfiles%[\\/]internet explorer)[\\/][^\\/]+$/

function forRegistry({ raw, platform }: Artifact): Hunted | null {
  const path = shape(raw).replace(/^(?:registry::|computer\\)?(?:hk\w+|hkey_\w+):?\\/, '').replace(/^(?:s-1-[\d-]+|sid|\*)\\/, '').replace(/^system\\(?:currentcontrolset|controlset\d+)\\/, '')
  const piece = path.split('*').map(part => part.replace(/^\\+|\\+$/g, '')).sort((a, b) => b.length - a.length)[0] ?? ''
  if (piece.length < 14 || !isAscii(piece) || !raw.toLowerCase().includes(piece) || /\.{3}/.test(piece) || /[{}<>[\]]|malicious|placeholder/.test(piece) || BUSY_KEY.test(piece)) return null
  return { kind: 'registry', platform, all: [piece], raw, others: 0 }
}

function forFile({ raw, platform }: Artifact): Hunted | null {
  const slash = platform === 'windows' ? '\\' : '/'
  const parts = shape(raw).split(/[\\/]/).filter(Boolean)
  const name = parts.at(-1) ?? ''
  const bare = name.replace(/\.\w{2,4}$/, '')
  // The name of an ordinary program finds that program.
  if (/[*%?{}<>[\]]/.test(name) || (OWN_FILE.test(name) && OWN_FOLDER.test(raw.toLowerCase())) || bare.length < 5 || !/\.\w{2,5}$/.test(name) || barePlatform(bare, '') !== null || /^(?:svchost|explorer|lsass|winlogon|services|csrss|index|config|setup|install|update|readme)$/.test(bare)) return null
  const folder = parts.at(-2) ?? ''
  const piece = `${folder && !/[*%$:{}<>[\]]|^\.+$/.test(folder) ? `${slash}${folder}` : ''}${slash}${name}`
  if (!isAscii(piece) || !raw.toLowerCase().replace(/[\\/]/g, slash).includes(piece)) return null
  return { kind: 'file', platform, all: [piece], raw, others: 0 }
}

export function huntFor(artifact: Artifact, id: string, field: Field): Hunted | null {
  switch (artifact.kind) {
    case 'command': return forProcess(artifact, id, field)
    case 'registry': return forRegistry(artifact)
    case 'file': return forFile(artifact)
    default: return null
  }
}

export interface About { title: string; url: string; source: string; date: string; techniques?: string[] }

export const PLATFORM: Record<Platform, string> = { windows: 'Windows', linux: 'Linux', macos: 'macOS' }
/** One query per log and system. Clauses that say the same become one. */
export const byTable = (clauses: readonly Clause[]): Clause[][] => [...Map.groupBy(unique(clauses), clause => `${clause.kind} ${clause.platform}`).values()]
const unique = (clauses: readonly Clause[]): Clause[] => [...new Map(clauses.map(clause => [JSON.stringify([clause.kind, clause.platform, clause.program, [...clause.all].sort()]), clause])).values()]

const kqlText = (text: string): string => (text.includes('\\') ? `@"${text.replaceAll('"', '""')}"` : `"${text.replaceAll('"', '\\"')}"`)
const KQL = {
  process: ['DeviceProcessEvents', 'FileName', 'ProcessCommandLine', 'Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine'],
  registry: ['DeviceRegistryEvents', '', 'RegistryKey', 'Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessCommandLine, RegistryKey, RegistryValueData'],
  file: ['DeviceFileEvents', '', 'FolderPath', 'Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessCommandLine, FolderPath, SHA256'],
} as const

function kql(clauses: Clause[]): string {
  const { kind } = clauses[0]!
  const [table, name, column, shown] = KQL[kind]
  const tests = clauses.map(clause => `(${[...(clause.program ? [`${name} =~ ${kqlText(clause.program)}`] : []), ...clause.all.map(piece => `${column} contains ${kqlText(piece)}`)].join(' and ')})`)
  return `${table}
| where Timestamp > ago(30d)
${kind === 'registry' ? '| extend RegistryKey = strcat(RegistryKey, @"\\", RegistryValueName)\n' : ''}| where ${tests.join('\n    or ')}
| project ${shown}`
}

export const splText = (text: string): string => text.replace(/[\\"]/g, '\\$&')
const SPL = { process: ['Processes', 'process_name', 'process', 'dest user parent_process_name process'], registry: ['Registry', '', 'registry_path', 'dest user registry_path registry_value_data'], file: ['Filesystem', '', 'file_path', 'dest user file_path file_hash'] } as const
function spl(clauses: Clause[]): string {
  const [model, name, column, shown] = SPL[clauses[0]!.kind]
  const tests = clauses.map(clause => `(${[...(clause.program ? [`${model}.${name}="${splText(clause.program)}"`] : []), ...clause.all.map(piece => `${model}.${column}="*${splText(piece)}*"`)].join(' ')})`)
  return `| tstats count min(_time) as first max(_time) as last from datamodel=Endpoint.${model}
  where earliest=-30d (${tests.join('\n    OR ')})
  by ${shown.split(' ').map(field => `${model}.${field}`).join(' ')}
| convert ctime(first) ctime(last)`
}

export const esqlText = (text: string): string => `"""*${text.replace(/[\\*?]/g, '\\$&')}*"""`
const ESQL = { process: 'process.command_line', registry: 'registry.path', file: 'file.path' } as const
function esql(clauses: Clause[]): string {
  const column = ESQL[clauses[0]!.kind]
  const tests = clauses.map(clause => `(${[...(clause.program ? [`TO_LOWER(process.name) == "${clause.program}"`] : []), ...clause.all.map(piece => `TO_LOWER(${column}) LIKE ${esqlText(piece)}`)].join(' AND ')})`)
  return `FROM logs-*, winlogbeat-*
| WHERE @timestamp >= NOW() - 30 days
| WHERE ${tests.join('\n    OR ')}
| KEEP @timestamp, host.name, user.name, ${column === 'process.command_line' ? 'process.parent.name, ' : 'process.name, '}${column}
| SORT @timestamp DESC
| LIMIT 1000`
}

export const yamlText = (text: string): string => `'${text.replaceAll("'", "''")}'`
const sigmaText = (text: string): string => yamlText(text.replace(/\\{2,}/g, run => run + run).replace(/[*?]/g, '\\$&'))
/** The same rule keeps the same ID from one build to the next. */
export function ruleId(text: string): string {
  let hex = ''
  for (let part = 0; part < 4; part++) { let hash = 0x811c9dc5 ^ part; for (const char of text) hash = Math.imul(hash ^ char.charCodeAt(0), 0x01000193); hex += (hash >>> 0).toString(16).padStart(8, '0') }
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`
}
const SIGMA = { process: ['process_creation', 'CommandLine'], registry: ['registry_set', 'TargetObject'], file: ['file_event', 'TargetFilename'] } as const
export const WHAT = { process: 'Commands', registry: 'Registry keys', file: 'Files' } as const
function sigma(clauses: Clause[], about: About): string {
  const { kind, platform } = clauses[0]!
  const [category, field] = SIGMA[kind]
  const slash = platform === 'windows' ? '\\' : '/'
  const name = (i: number): string => (clauses.length > 1 ? `selection_${i + 1}` : 'selection')
  const body = clauses.map((clause, i) => `    ${name(i)}:
${clause.program ? `        Image|endswith: ${sigmaText(`${slash}${clause.program}`)}\n` : ''}${clause.all.length > 1 ? `        ${field}|contains|all:\n${clause.all.map(piece => `            - ${sigmaText(piece)}`).join('\n')}` : `        ${field}|contains: ${sigmaText(clause.all[0]!)}`}`).join('\n')
  return `title: ${yamlText(`${WHAT[kind]} on ${PLATFORM[platform]}: ${about.title}`)}
id: ${ruleId(`${about.url} ${kind} ${platform}`)}
status: experimental
description: ${yamlText(`${WHAT[kind]} that ${about.source} reported. Written by HuntDeck for a hunt, so review each result.`)}
references:
    - ${about.url}
author: HuntDeck
date: ${about.date}
${about.techniques?.length ? `tags:\n${about.techniques.slice(0, 12).map(id => `    - attack.${id.toLowerCase()}`).join('\n')}\n` : ''}logsource:
    product: ${platform}
    category: ${category}
detection:
${body}
    condition: ${clauses.length > 1 ? '1 of selection_*' : 'selection'}
falsepositives:
    - Administrators who do the same on purpose
level: medium`
}

export const comment = (language: Language, lines: string[]): string =>
  lines.map(line => (language === 'spl' ? `\`\`\`${line.replaceAll('`', "'")}\`\`\`` : `${language === 'sigma' ? '#' : '//'} ${line}`)).join('\n')

/** One text with every query for these hunts. */
export function write(language: Language, clauses: readonly Clause[], about: About): string {
  const groups = byTable(clauses)
  const texts = groups.map(group => (language === 'kql' ? kql(group) : language === 'spl' ? spl(group) : language === 'esql' ? esql(group) : sigma(group, about)))
  const head = comment(language, [about.title, `Source: ${about.source}, ${about.date}, ${about.url}`])
  if (language === 'sigma') return texts.join('\n---\n')
  // A search in Splunk has to start with the command, so the source goes last.
  if (language === 'spl') return texts.map(text => `${text}\n${head}`).join('\n\n')
  return `${head}\n${texts.map((text, i) => (groups.length > 1 ? `${comment(language, [`${WHAT[groups[i]![0]!.kind]} on ${PLATFORM[groups[i]![0]!.platform]}`])}\n${text}` : text)).join('\n\n')}`
}

/** Plain addresses and hashes, not defanged. */
export interface Signs { ip?: string[]; domain?: string[]; sha256?: string[]; sha1?: string[]; md5?: string[] }

const quoted = (list: string[]): string => list.map(value => `"${value.replace(/["\\]/g, '')}"`).join(', ')
export const chunk = (list: string[]): string => (list.length ? `\n  ${quoted(list).match(/.{1,110}(?:, |$)/g)!.map(line => line.trimEnd()).join('\n  ')}\n` : '')

/** One text that looks for addresses and hashes. */
export function writeSigns(language: Language, { ip = [], domain = [], sha256 = [], sha1 = [], md5 = [] }: Signs, about: About): string {
  const hashes = [...sha256, ...sha1, ...md5]
  const head = comment(language, [about.title, about.url ? `Source: ${about.source}, ${about.date}, ${about.url}` : `Source: ${about.source}, ${about.date}`])
  if (language === 'kql') {
    const lets = [ip.length && `let addresses = dynamic([${chunk(ip)}]);`, domain.length && `let names = dynamic([${chunk(domain)}]);`, sha256.length && `let sha256 = dynamic([${chunk(sha256)}]);`, sha1.length && `let sha1 = dynamic([${chunk(sha1)}]);`, md5.length && `let md5 = dynamic([${chunk(md5)}]);`]
    const net = [ip.length && 'RemoteIP in (addresses)', domain.length && 'RemoteUrl has_any (names)'].filter(Boolean)
    const file = [sha256.length && 'SHA256 in~ (sha256)', sha1.length && 'SHA1 in~ (sha1)', md5.length && 'MD5 in~ (md5)'].filter(Boolean)
    const parts = [...(net.length ? [`(DeviceNetworkEvents | where Timestamp > ago(30d) | where ${net.join(' or ')})`] : []), ...(file.length ? ['DeviceFileEvents', 'DeviceProcessEvents', 'DeviceImageLoadEvents'].map(table => `(${table} | where Timestamp > ago(30d) | where ${file.join(' or ')})`) : [])]
    return `${head}\n${lets.filter(Boolean).join('\n')}\nunion isfuzzy=true\n  ${parts.join(',\n  ')}\n| project Timestamp, DeviceName, ActionType, ${[net.length && 'RemoteIP, RemoteUrl', file.length && 'FileName, FolderPath, SHA256'].filter(Boolean).join(', ')}, InitiatingProcessCommandLine\n| sort by Timestamp desc`
  }
  if (language === 'esql') {
    const any = (field: string, list: string[]): string => `${field}: (${list.map(value => `"${value}"`).join(' or ')})`
    const tests = [ip.length && any('destination.ip', ip), domain.length && any('dns.question.name', domain), domain.length && any('destination.domain', domain), domain.length && any('url.domain', domain),
      ...([['sha256', sha256], ['sha1', sha1], ['md5', md5]] as const).flatMap(([name, list]) => (list.length ? [any(`file.hash.${name}`, list), any(`process.hash.${name}`, list)] : []))].filter(Boolean)
    return `${head}\nFROM logs-*, winlogbeat-*, packetbeat-*\n| WHERE @timestamp >= NOW() - 30 days\n| WHERE ${tests.map(part => `KQL("""${part}""")`).join('\n    OR ')}\n| SORT @timestamp DESC\n| LIMIT 1000`
  }
  if (language === 'spl') {
    const search = (model: string, field: string, list: string[], shown: string): string => {
      const [, table = ''] = model.split('.')
      return `| tstats count min(_time) as first max(_time) as last from datamodel=${model}\n  where earliest=-30d ${table}.${field} IN (${chunk(list)})\n  by ${shown.split(' ').map(name => `${table}.${name}`).join(' ')}`
    }
    const wide = domain.flatMap(name => [name, `*.${name}`])
    const parts = [ip.length && search('Network_Traffic.All_Traffic', 'dest_ip', ip, 'src dest_ip dest_port'), domain.length && search('Network_Resolution.DNS', 'query', wide, 'src query'),
      hashes.length && search('Endpoint.Filesystem', 'file_hash', hashes, 'dest file_path file_hash'), hashes.length && search('Endpoint.Processes', 'process_hash', hashes.map(hash => `*${hash}*`), 'dest process process_hash')].filter(Boolean) as string[]
    return `${parts.map((part, i) => (i ? `| append [${part}]` : part)).join('\n')}\n${head}`
  }
  const rule = (category: string, what: string, detection: string): string => `title: ${yamlText(`${what}: ${about.title}`)}
id: ${ruleId(`${about.title} ${about.date} ${category}`)}
status: experimental
description: ${yamlText(`${what} named by ${about.source}. Collected by HuntDeck. Addresses change hands, so check the date.`)}
${about.url ? `references:\n    - ${about.url}\n` : ''}author: HuntDeck
date: ${about.date}
logsource:
    category: ${category}
detection:
    selection:
${detection}
    condition: selection
falsepositives:
    - An address that has a new owner
level: high`
  const list = (values: string[]): string => values.map(value => `            - ${yamlText(value)}`).join('\n')
  return [ip.length && rule('network_connection', 'Connections to addresses', `        DestinationIp:\n${list(ip)}`),
    domain.length && rule('dns_query', 'Lookups of names', `        - QueryName:\n${list(domain).replace(/^ {12}/gm, '            ')}\n        - QueryName|endswith:\n${list(domain.map(name => `.${name}`))}`),
    hashes.length && rule('process_creation', 'Programs with known hashes', `        Hashes|contains:\n${list(hashes)}`)].filter(Boolean).join('\n---\n')
}
