import { chunk, comment, esqlText, ruleId, splText, yamlText, type About, type Language } from './hunt.ts'

/** What an article names and a log shows: files, packages, web paths and user agents. */
export interface Named { file?: string[]; package?: string[]; web?: string[]; agent?: string[] }

/** More than this makes a query that nobody reads. */
const MOST = 25
const unique = (list: string[]): string[] => [...new Set(list)].slice(0, MOST)
const baseName = (file: string): string => file.split(/[\\/]/).pop()!.toLowerCase()
/** `name@1.2` is how npm writes a version, and `name==1.2` how pip does. */
const spellings = (name: string): string[] => { const at = name.lastIndexOf('@'); return at > 0 ? [name, `${name.slice(0, at)}==${name.slice(at + 1)}`] : [name.replace('==', '@'), name] }
const orLines = (parts: string[]): string => parts.join('\n    OR ')

/** One text that looks for these names. The names come from the article, so a hit needs a second look. */
export function writeNames(language: Language, named: Named, about: About): string {
  const files = unique((named.file ?? []).map(baseName))
  const packages = unique((named.package ?? []).flatMap(spellings).map(name => name.toLowerCase()))
  const paths = unique((named.web ?? []).map(path => path.split('?')[0]!).filter(path => path.length > 4))
  const agents = unique(named.agent ?? [])
  if (!files.length && !packages.length && !paths.length && !agents.length) return ''
  const head = comment(language, [about.title, `Source: ${about.source}, ${about.date}, ${about.url}`])
  switch (language) {
    case 'kql': {
      const out: string[] = []
      if (files.length) out.push(`let files = dynamic([${chunk(files)}]);
union isfuzzy=true
  (DeviceFileEvents | where Timestamp > ago(30d) | where FileName in~ (files)),
  (DeviceProcessEvents | where Timestamp > ago(30d) | where FileName in~ (files) or ProcessCommandLine has_any (files))
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, ProcessCommandLine, InitiatingProcessCommandLine
| sort by Timestamp desc`)
      if (packages.length) out.push(`// Lock files and build logs show more than this.
let packages = dynamic([${chunk(packages)}]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has_any (packages)
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine`)
      if (paths.length || agents.length) out.push(`// For IIS logs in Microsoft Sentinel. Change the table for another web server.
${[paths.length && `let paths = dynamic([${chunk(paths)}]);`, agents.length && `let agents = dynamic([${chunk(agents)}]);`].filter(Boolean).join('\n')}
W3CIISLog
| where TimeGenerated > ago(30d)
| where ${[paths.length && 'csUriStem has_any (paths)', agents.length && 'replace_string(csUserAgent, "+", " ") has_any (agents)'].filter(Boolean).join(' or ')}
| project TimeGenerated, Computer, cIP, csMethod, csUriStem, csUriQuery, scStatus, csUserAgent`)
      return `${head}\n${out.join('\n\n')}`
    }
    case 'esql': {
      const like = (field: string, list: string[]): string[] => list.map(value => `TO_LOWER(${field}) LIKE ${esqlText(value.toLowerCase())}`)
      const tests = [...(files.length ? [`TO_LOWER(file.name) IN (${files.map(name => `"${name.replace(/["\\]/g, '')}"`).join(', ')})`, `TO_LOWER(process.name) IN (${files.map(name => `"${name.replace(/["\\]/g, '')}"`).join(', ')})`] : []),
        ...like('process.command_line', packages), ...like('url.path', paths), ...like('user_agent.original', agents)]
      return `${head}\nFROM logs-*, winlogbeat-*, packetbeat-*\n| WHERE @timestamp >= NOW() - 30 days\n| WHERE ${orLines(tests)}\n| SORT @timestamp DESC\n| LIMIT 1000`
    }
    case 'spl': {
      const search = (model: string, field: string, list: string[], shown: string): string => {
        const table = model.split('.').pop()!
        return `| tstats count min(_time) as first max(_time) as last from datamodel=${model}\n  where earliest=-30d ${table}.${field} IN (${list.map(value => `"${splText(value)}"`).join(', ')})\n  by ${shown.split(' ').map(name => `${table}.${name}`).join(' ')}`
      }
      const wide = (list: string[]): string[] => list.map(value => `*${value}*`)
      const parts = [files.length && search('Endpoint.Filesystem', 'file_name', files, 'dest user file_path'), files.length && search('Endpoint.Processes', 'process_name', files, 'dest user process'),
        packages.length && search('Endpoint.Processes', 'process', wide(packages), 'dest user process'), paths.length && search('Web.Web', 'url', wide(paths), 'src dest url status'),
        agents.length && search('Web.Web', 'http_user_agent', wide(agents), 'src dest url http_user_agent')].filter(Boolean) as string[]
      return `${parts.map((part, i) => (i ? `| append [${part}]` : part)).join('\n')}\n${head}`
    }
    case 'sigma': {
      const list = (values: string[], indent = 12): string => values.map(value => `${' '.repeat(indent)}- ${yamlText(value.replace(/\\{2,}/g, run => run + run).replace(/[*?]/g, '\\$&'))}`).join('\n')
      const rule = (category: string, what: string, detection: string): string => `title: ${yamlText(`${what}: ${about.title}`)}
id: ${ruleId(`${about.url} names ${category} ${what}`)}
status: experimental
description: ${yamlText(`${what} that ${about.source} names. Collected by HuntDeck for a hunt, so review each result.`)}
references:
    - ${about.url}
author: HuntDeck
date: ${about.date}
logsource:
    category: ${category}
detection:
    selection:
${detection}
    condition: selection
falsepositives:
    - Other software that uses the same name
level: medium`
      const ends = files.flatMap(name => [`\\${name}`, `/${name}`])
      return [files.length && rule('file_event', 'Files', `        TargetFilename|endswith:\n${list(ends)}`), files.length && rule('process_creation', 'Programs', `        Image|endswith:\n${list(ends)}`),
        packages.length && rule('process_creation', 'Packages', `        CommandLine|contains:\n${list(packages)}`),
        (paths.length || agents.length) && rule('webserver', 'Web requests', [paths.length && `        - cs-uri-stem|contains:\n${list(paths)}`, agents.length && `        - cs-user-agent|contains:\n${list(agents)}`].filter(Boolean).join('\n'))].filter(Boolean).join('\n---\n')
    }
  }
}
