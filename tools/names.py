"""Reduces MITRE's ATT&CK STIX bundle to the groups, malware and tools that reports name.

    python3 tools/names.py enterprise-attack.json knowledge/names.json

The bundle is at https://github.com/mitre-attack/attack-stix-data.
"""
import json
import re
import sys

objects = json.load(open(sys.argv[1], encoding="utf-8"))["objects"]
live = {o["id"]: o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")}
# ATT&CK files this tool under its maker.
RENAME = {"S0591": "ScreenConnect"}
KIND = {"intrusion-set": "group", "malware": "malware", "tool": "tool"}
# Programs of the computer itself. Every report names them, and they are nobody's malware.
SYSTEM = {"S0039", "S0075", "S0096", "S0097", "S0099", "S0100", "S0101", "S0102", "S0103", "S0104", "S0105", "S0106", "S0108", "S0110", "S0111", "S0057", "S0095", "S0160", "S0190", "S0193", "S0359", "S0361", "S0404", "S0645", "S1205", "S1176", "S0183"}


def code(o):
    return next(r["external_id"] for r in o["external_references"] if r["source_name"] == "mitre-attack")


def first_sentence(text):
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"</?code>", "", re.sub(r"\s+", " ", text)).strip()
    end = re.search(r"(?<!\bU\.S)(?<!\be\.g)(?<!\bi\.e)(?<!\b[A-Z])\.(?= [A-Z]|$)", text)
    text = text[:end.end()] if end else text
    return text if len(text) <= 320 else text[:text.rfind(" ", 0, 316)] + " ..."


uses = {}
for o in live.values():
    if o["type"] == "relationship" and o["relationship_type"] == "uses":
        target = live.get(o["target_ref"])
        if target and target["type"] == "attack-pattern":
            uses.setdefault(o["source_ref"], set()).add(code(target))

result = []
for o in live.values():
    if o["type"] not in KIND or code(o) in SYSTEM:
        continue
    name = RENAME.get(code(o), o["name"])
    also = [n for n in dict.fromkeys([*o.get("aliases", []), *o.get("x_mitre_aliases", [])]) if n != name]
    result.append({"id": code(o), "kind": KIND[o["type"]], "name": name, **({"also": also} if also else {}),
                   "about": first_sentence(o.get("description")), "techniques": sorted(uses.get(o["id"], []))})
result.sort(key=lambda item: item["id"])
with open(sys.argv[2], "w", encoding="utf-8") as out:
    out.write("[\n" + ",\n".join(json.dumps(item, ensure_ascii=False) for item in result) + "\n]\n")
print(len(result))
