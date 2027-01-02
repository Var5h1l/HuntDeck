import { isCheckSection, normalizeText, type Block } from '../engine/extract.ts'
import { barePlatform, INTERPRETERS } from '../engine/programs.ts'

export const CLUE_KINDS = ['file', 'package', 'web', 'agent'] as const
export type ClueKind = typeof CLUE_KINDS[number]

/**
 * Names that an article sets in code type and that a log would show: files,
 * packages, web addresses on the attacked server, and user agents. A command
 * goes through the extractor, and an address or hash through `signsIn`.
 */
export type Clues = Partial<Record<ClueKind, string[]>>

/** Sections that tell the reader what to install, change or read next. */
const ADVICE = /mitigat|recommend|remediat|respond|response|harden|prevent|best practice|upgrad|patch|how to (?:fix|protect|update)|reference|learn more|protect|solution/i
const ROOT = /^\/(?:etc|usr|tmp|var|home|opt|root|s?bin|dev|proc|sys|lib\d*|run|srv|mnt|boot|library|users|applications|private|volumes|system|selinux)(?:\/|$)/i
const ENDING = /\.(?:exe|dll|sys|scr|ps1|psm1|bat|cmd|vbs|vbe|hta|lnk|msi|iso|cpl|aspx|ashx|sh|elf|so|service|timer|pth|plist|dylib|dmg|pkg|apk|jar|war|jsp|jspx|php|py|js|cjs|mjs)$/i
/** In running text only endings that nobody writes by accident. */
const IN_TEXT = /(?<![\w/\\.@-])[\w][\w.+-]{2,50}\.(?:exe|dll|ps1|bat|vbs|hta|lnk|msi|scr|pth|dylib|aspx|jsp)(?![\w/\\-])/gi
/** Files that every project or every system has. */
const ORDINARY = /^(?:setup|index|main|config|settings|app|server|client|test|tests|utils?|common|core|install|build|package|manage|conftest|__init__|version|startup|background|content|popup|postinstall|preinstall|webpack|vite|jest|gulpfile|eslint|next|node|python\d*|java|web|global|default|example|file|script|payload|program|sample|docker-entrypoint|entrypoint|run|start)(?:\.(?:config|conf|test|spec|min))?\.\w+$/i
const OWN = /^(?:svchost|explorer|lsass|winlogon|services|csrss|wininit|smss|taskhostw?|spoolsv|dllhost|ntdll|kernel32|kernelbase|user32|advapi32|amsi|crypt32|msedge|chrome|firefox|brave|winword|excel|outlook|powerpnt|teams|w3wp|javaw?|sqlservr|putty|winsqlite3|qemu-system-\w+)\.(?:exe|dll)$/i
/** Services whose name ends like a shell script. */
const SERVICE = /^(?:ntfy|surge|envs|skills|transfer|temp|bun|sh|fly|brew)\.sh$|^[\w-]+\.[\w.-]+\.sh$/i
/** What ordinary programs and browsers send. */
const PLAIN_AGENT = /^(?:curl|wget|pip|npm|node|python-requests|python-urllib|python|go-http-client|axios|okhttp|node-fetch|java|libwww-perl|mozilla)\/[\d.]+$|\(KHTML, like Gecko\)(?: (?:Chrome|Version|Mobile|Safari|Edg|Firefox)\/[\w.]+)+$/i
const unique = (list: string[]): string[] => [...new Map(list.map(item => [item.toLowerCase(), item])).values()]
const MOST = 40

const isOrdinary = (name: string): boolean => {
  const bare = name.replace(/\.\w+$/, '').toLowerCase()
  return ORDINARY.test(name) || OWN.test(name) || INTERPRETERS.has(bare) || barePlatform(bare, '') !== null
}

export function kindOfClue(text: string): [ClueKind, string] | null {
  if (text.length < 4 || text.length > 160 || /^h(?:tt|xx)ps?:|[<>{}|…]|\.\.\.|example|placeholder|, | and /i.test(text)) return null
  if (/^(?:Mozilla\/5\.0 \(.{4,}|[A-Za-z][\w.-]{2,40}\/\d+(?:\.\d+)+(?: \([^)]+\))?)$/.test(text)) return PLAIN_AGENT.test(text) ? null : ['agent', text]
  if (/^(?:@[\w.-]+\/)?[\w.-]+(?:\/[\w.-]+)?@v?\d+(?:\.\d+)+(?:[.+-][\w.+-]*)?$/.test(text) || /^[\w.-]+==\d[\w.]*$/.test(text)) return ['package', text]
  if (/^(?:[a-z]:|%\w+%|\$env:\w+)\\[^*?"%]{3,}$/i.test(text) || /^~\/\.?[\w][\w./ -]{3,}$/.test(text) || (ROOT.test(text) && /^\/[\w.~ -]+(?:\/[\w.@~ +-]+)+$/.test(text))) {
    const name = text.split(/[\\/]/).pop()!
    // A folder or a key file that everyone has is where attackers look, and not what they leave.
    return name.includes('.') && !name.startsWith('.') && !isOrdinary(name) && ENDING.test(name) ? ['file', text] : null
  }
  const [, method = '', path = ''] = /^(?:(GET|POST|PUT|PATCH|DELETE|HEAD)\s+)?(\/[\w.~%@:-]+(?:\/[\w.~%@:-]*)*(?:\?[^\s"']*)?)$/.exec(text) ?? []
  if (path && !ROOT.test(path) && !/^\/(?:repos|actions|orgs)\//.test(path) && (method || path.split('/').length > 2 || /\?|\.(?:php|aspx?|ashx|jspx?|cgi|do)\b/.test(path)) && path.length > 5) return ['web', path.replace(/\?$/, '')]
  if (/^[\w@][\w.@+-]{2,70}$/.test(text) && ENDING.test(text) && !isOrdinary(text) && !SERVICE.test(text)) return ['file', text]
  return null
}

export function cluesIn(blocks: readonly Block[]): Clues {
  const found: Record<ClueKind, string[]> = { file: [], package: [], web: [], agent: [] }
  for (const { text, form, heading } of blocks) {
    if (ADVICE.test(heading)) continue
    if (form === 'prose') { for (const [name] of normalizeText(text).matchAll(IN_TEXT)) if (!isOrdinary(name)) found.file.push(name); continue }
    const clue = kindOfClue(normalizeText(text).replace(/[,;:]$/, ''))
    if (clue) found[clue[0]].push(clue[1])
  }
  // A path says more than its last part.
  const files = unique(found.file)
  found.file = files.filter(file => /[\\/]/.test(file) || !files.some(other => other !== file && other.toLowerCase().split(/[\\/]/).pop() === file.toLowerCase()))
  return Object.fromEntries(CLUE_KINDS.flatMap(kind => { const list = unique(found[kind]).slice(0, MOST); return list.length ? [[kind, list]] : [] }))
}

const CHECK = /^(?:sudo\s+)?(?:grep|rg|egrep|find|ls|cat|docker|kubectl|git|gh|npm|pnpm|yarn|pip3?|uv|python3?|node|journalctl|ausearch|lsof|ss|netstat|ps|systemctl|sha256sum|shasum|strings|jq|dpkg|rpm|Get-\w+|Test-Path|Select-String|reg(?:\.exe)?\s+query|sc(?:\.exe)?\s+q|schtasks(?:\.exe)?\s+\/query|certutil|where)(?:\s|$)/i
/** Something that changes the computer is no check. */
const CHANGES = /\b(?:rm|install|uninstall|upgrade|update|rotate|revoke|delete|Remove-\w+|Set-\w+|kill|--fix|push|reset|prune|stop|disable|enable|-delete|-exec\s+rm|curl|wget|iex|eval)\b|>\s*\/(?!dev\/null)/i

/** Commands that an article gives its readers to see whether they were hit. */
export function checksIn(blocks: readonly Block[]): string[] {
  const out: string[] = []
  for (const { text, form, heading } of blocks) {
    if (form !== 'code' || !isCheckSection(heading)) continue
    for (const line of text.replace(/\\\r?\n\s*/g, ' ').replace(/\|[ \t]*\r?\n\s*/g, '| ').split(/\r?\n|\u2028/)) {
      const command = normalizeText(line).trim().replace(/^(?:\$|PS>|>)\s+/, '')
      if (command.length > 6 && command.length <= 300 && /\s/.test(command) && CHECK.test(command) && !/\bdo$|[({]$/.test(command) && !CHANGES.test(command) && !/[|\\`]$|\b(?:the|your)\b.*\b(?:is|are|for)\b/.test(command)) out.push(command)
    }
  }
  return unique(out).slice(0, 12)
}

export const countClues = (clues: Clues = {}): number => Object.values(clues).reduce((sum, list) => sum + list.length, 0)
