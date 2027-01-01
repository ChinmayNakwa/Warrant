"""Rank Windows ATT&CK candidates without reading capture names, labels or descriptions."""
import ntpath
import re
from functools import lru_cache

from rdflib import RDF, RDFS

from backend.guardrail.ontology import WR, indicators, observable_kinds, ontology_graph, platforms


@lru_cache
def catalog():
    graph = ontology_graph()
    rows = {}
    for node in graph.subjects(RDF.type, WR.Technique):
        key = str(graph.value(node, WR.techniqueId))
        if "Windows" in platforms(key) and observable_kinds(key):
            rows[key] = (str(graph.value(node, RDFS.label)), observable_kinds(key), indicators(key))
    return rows


def lineage(events, anchor):
    """Only descendants found through process creation edges belong to this tree."""
    if not anchor or not any(e.get("process_guid") == anchor for e in events):
        return set()
    tree = {anchor}
    while True:
        children = {e["process_guid"] for e in events if e.get("event_type") == "process"
                    and e.get("parent_process_guid") in tree and e.get("process_guid")}
        if children <= tree:
            return tree
        tree.update(children)


def executable(event):
    return ntpath.basename(event.get("image") or "").casefold()


def actions(event):
    """Specific actions outrank generic indicators. These are hints, never verdicts."""
    image = executable(event)
    cmd = (event.get("command_line") or "").casefold()
    target = (event.get("target_object") or "").casefold()
    if event["event_type"] == "registry":
        if "currentversion\\run" in target:
            return ["T1547.001"]
        # Routine application state writes also appear as registry events.
        return ["T1112"] if any(part in target for part in (
            "\\policies\\", "\\services\\", "\\winlogon\\", "\\extensions\\policy",
        )) else []
    if event["event_type"] != "process":
        return []
    if image in ("net.exe", "net1.exe"):
        match = re.match(r'^\s*(?:"[^"]+"|\S+)\s+(user|localgroup|group)\b', cmd)
        if match and not re.search(r"\s/(add|delete|active|expires)\b|[&|<>]", cmd):
            group = match[1] != "user"
            domain = match[1] == "group" or re.search(r"\s/domain\b", cmd)
            return [("T1069" if group else "T1087") + (".002" if domain else ".001")]
    if image == "reg.exe":
        if "userinitmprlogonscript" in cmd and " add " in cmd:
            return ["T1037.001"]
        if " query " in cmd and "\\software\\" in cmd:
            return ["T1518", "T1012"]
        if " add " in cmd and ("\\services\\eventlog" in cmd or "processcreationincludecmdline" in cmd):
            return ["T1685.001", "T1112"]
    if image == "wevtutil.exe" and re.search(r"\s(sl|set-log)\b", cmd):
        return ["T1685.001"]
    if image == "auditpol.exe" and re.search(r"\s/(clear|set)\b", cmd):
        return ["T1685.001"]
    if image in ("powershell.exe", "pwsh.exe") and re.search(r"\s-enc(?:odedcommand)?\s", cmd):
        return ["T1059.001", "T1027"]
    if image == "wuauclt.exe" and "/updatedeploymentprovider" in cmd:
        return ["T1218"]
    if image == "netsh.exe" and "firewall" in cmd:
        return ["T1686"]
    return []


def transfer_refs(events, tree):
    """A process with an explicit retrieval or obfuscation plus a network-to-file sequence."""
    connected = set()
    saved = set()
    starts = {}
    for event in events:
        guid = event.get("process_guid")
        if guid not in tree:
            continue
        kind = event["event_type"]
        if kind == "process":
            starts[guid] = event
        elif kind == "network" and event.get("dest_ip"):
            connected.add(guid)
        elif kind == "file" and guid in connected and event.get("target_object"):
            saved.add(guid)
    for guid, event in starts.items():
        if guid not in connected:
            continue
        cmd = (event.get("command_line") or "").casefold()
        shell = executable(event) in ("powershell.exe", "pwsh.exe")
        fetch = shell and re.search(r"\b(?:download(?:file|string|data)|invoke-webrequest|iwr|invoke-restmethod)\b", cmd)
        if (fetch and re.search(r"https?://", cmd)) or (guid in saved and "T1027" in actions(event)):
            yield event["ref"]


def candidates(events, anchor, limit=8):
    tree = lineage(events, anchor)
    if not tree:
        return []
    transfers = set(transfer_refs(events, tree))
    ranked = {}
    for event in events:
        if event.get("process_guid") not in tree or not re.fullmatch(r"e[0-9]+", event.get("ref", "")):
            continue
        direct = event["process_guid"] == anchor
        kind = event["event_type"]
        specific = actions(event)
        if event["ref"] in transfers:
            specific.insert(0, "T1105")
        image = executable(event)
        # Do not promote a filename found inside arbitrary command arguments.
        text = image if kind == "process" else (event.get("target_object") or "").casefold()
        for key, (name, kinds, terms) in catalog().items():
            if kind not in kinds:
                continue
            if key in specific:
                weight = 100 - specific.index(key)
            elif terms and any(term in text for term in terms):
                weight = 50
            else:
                continue
            score = weight + (30 if direct else 0) + (10 if kind == "process" else 0)
            item = (-score, key, name, event["ref"])
            if key not in ranked or item < ranked[key]:
                ranked[key] = item
    return [(key, name, ref) for _, key, name, ref in sorted(ranked.values())[:limit]]


def _wmi_context(events, anchor):
    """Pair a visible provider with its direct child without copying raw telemetry."""
    starts = [e for e in events if e["event_type"] == "process"
              and re.fullmatch(r"e[0-9]+", e.get("ref", ""))]
    tree = lineage(events, anchor)
    providers = {e["process_guid"]: e["ref"] for e in starts
                 if e.get("process_guid") in tree and executable(e) == "wmiprvse.exe"}
    for child in starts:
        parent = providers.get(child.get("parent_process_guid"))
        if (parent and child.get("process_guid") in tree
                and child.get("process_guid") != child.get("parent_process_guid")
                and executable(child) not in {"", "conhost.exe"}):
            return (f"\nWMI provider ({parent}) launched a child ({child['ref']}). "
                    "If the linked chain shows abuse, assess T1047 separately from child behavior. "
                    "Cite both process events. Routine provider activity alone is insufficient.")
    return ""


def candidate_text(events, anchor):
    hints = candidates(events, anchor)
    context = _wmi_context(events, anchor)
    if not hints:
        return context
    return ("\nRanked ATT&CK hypotheses from the alerted process tree. Verify each against the cited "
            "event. Omit unsupported hypotheses. A tool name alone is insufficient.\n"
            + "\n".join(f"{key} {name} ({ref})" for key, name, ref in hints) + context)


def evidence_problem(technique, by_ref, tree):
    """Require positive evidence on the tree, not a coincidence elsewhere on the host."""
    rows = [by_ref[r] for r in technique.events if r in by_ref]
    if not tree or not rows:
        return None
    linked = [r for r in rows if r.get("process_guid") in tree or r.get("target_process_guid") in tree]
    if not linked:
        return "technique_unrelated"
    key = technique.id
    if key == "T1059.003" and not any(
        r["event_type"] == "process" and executable(r) == "cmd.exe" for r in linked
    ):
        return "technique_shell"
    if key == "T1059.001" and not any(
        executable(r) in ("powershell.exe", "pwsh.exe") or
        any(term in (r.get("command_line") or "").casefold() for term in ("powershell", "pwsh")) or
        "system.management.automation" in (r.get("target_object") or "").casefold() for r in linked
    ):
        return "technique_shell"
    if key == "T1071" or key.startswith("T1071."):
        schemes = {"T1071.001": ("http", "https"), "T1071.002": ("ftp", "sftp", "smb"),
                   "T1071.003": ("smtp", "imap", "pop3"), "T1071.004": ("dns",)}
        allowed = schemes.get(key, tuple(s for group in schemes.values() for s in group))
        if not any(r["event_type"] == "process" and any(
                s + "://" in (r.get("command_line") or "").casefold() for s in allowed) for r in linked):
            return "technique_protocol"
    if key.startswith(("T1069", "T1087")) or key == "T1098":
        scoped = {t for row in linked for t in actions(row) if t.startswith(("T1069.", "T1087."))}
        if scoped and key not in scoped:
            return "technique_scope"
    if key == "T1574.001" and all(r["event_type"] == "module" for r in linked):
        return "technique_module"
    return None
