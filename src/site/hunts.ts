import { gunzipSync } from 'node:zlib'
import { readFile } from 'node:fs/promises'
import { parse } from 'yaml'
import { evaluate } from '../engine/evaluate.ts'
import { eventsFor } from '../engine/events.ts'
import { huntFor, processesOf, write, type About, type Clause, type Field, type Hunted, type Seen } from '../engine/hunt.ts'
import { compileKql } from '../engine/kql.ts'
import { compileRule } from '../engine/sigma.ts'
import type { Artifact, Category, Node } from '../engine/types.ts'
import type { Behaviour } from '../pipeline/ledger.ts'

const SAMPLE = 'data/normal-sample.jsonl.gz'

/** Commands from normal machines. A hunt that finds them would bury the one that matters. */
export async function loadNormal(): Promise<Seen[]> {
  return gunzipSync(await readFile(SAMPLE)).toString().split('\n').filter(Boolean).map(line => JSON.parse(line) as { command: string; image: string })
    .map(({ command, image }) => ({ program: (image.split('\\').pop() ?? '').toLowerCase(), text: command.toLowerCase() }))
}

const NOBODY: About = { title: 'test', url: 'https://example.net/', source: 'test', date: '2026-01-01' }
const finds = (artifact: Artifact, category: Category, ast: Node): boolean =>
  eventsFor(artifact).some(event => event.category === category && evaluate(ast, event).value === true)

/** Runs the written Sigma rule and the written KQL against the event that the command leaves behind. */
export function provesItself(clause: Clause, artifact: Artifact): boolean {
  const rule = compileRule(parse(write('sigma', [clause], NOBODY)), 'rules/test.yml')
  const query = compileKql(write('kql', [clause], NOBODY))
  return rule !== null && finds(artifact, rule.category, rule.ast) && finds(artifact, query.category, query.ast)
}

export interface Hunts { of: Map<string, Hunted>; normal: number; failed: Hunted[] }

/** A hunt for each thing attackers did. One that does not find its own command is left out. */
export function writeHunts(behaviours: Behaviour[], normal: Seen[]): Hunts {
  const field: Field = { normal, attacks: behaviours.filter(b => b.artifact.kind === 'command').flatMap(b => processesOf(b.artifact).map(seen => ({ ...seen, id: b.id }))) }
  const of = new Map<string, Hunted>()
  const failed: Hunted[] = []
  for (const b of behaviours) {
    if (b.verdict.outcome === 'routine') continue
    const hunt = huntFor(b.artifact, b.id, field)
    if (!hunt) continue
    if (provesItself(hunt, b.artifact)) of.set(b.id, hunt)
    else failed.push(hunt)
  }
  return { of, normal: normal.length, failed }
}
