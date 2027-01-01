"""Review intent separately from structural validity, using only the alert's process tree."""
import ntpath
import re

from backend.guardrail.answer import Answer
from backend.guardrail.guard import EnforcedAnswer

# Read-only commands and administration tools can be used for legitimate work.
# Never clear an alert or promote it to malicious on these heuristics.
_DISCOVERY = {
    "net.exe": r"\s(?:user|group|localgroup|view|accounts)\b",
    "net1.exe": r"\s(?:user|group|localgroup|view|accounts)\b",
    "reg.exe": r"\squery\b",
    "wmic.exe": r"\s(?:get|list)\b",
}
_ADMIN = {
    "netsh.exe": r"\s(?:advfirewall\s+)?firewall\s+add\s+rule\b",
    "wevtutil.exe": r"\s(?:sl|set-log)\b",
    "installutil.exe": r"\s/(?:u|uninstall)\b",
    "schtasks.exe": r"\s/create\b",
}
_DOCUMENT = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
_RISK = re.compile(r"\b(?:powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript|cmd)(?:\.exe)?\b"
                   r"|https?://|-(?:enc|encodedcommand)\b|\\(?:temp|public|appdata)\\", re.I)


def _review_boundary(command, parent, related):
    """An otherwise benign answer needs review when observed effects cross trust boundaries."""
    for row in related:
        target = ntpath.normpath(row.get("target_object") or "").casefold()
        kind = row["event_type"]
        if kind == "module" and re.search(r"\\(?:removable|downloads|public)\\", target):
            return "A library was loaded from a shared or removable location. Verify its origin."
        if kind == "registry" and re.search(
                r"\\(?:proxy(?:server|enable|override)?|autoconfigurl|internet settings)(?:\\|$)", target):
            return "A proxy setting changed. Confirm authorization before clearing the alert."
        if parent != "explorer.exe":
            continue
        if (kind == "file" and re.search(r"\\users\\public\\", target)
                and ntpath.splitext(target)[1] in {".csv", ".zip", ".log", ".7z", ".bak", ".tar"}):
            return "An interactive process wrote an archive or data file to a shared profile. Check its scope."
        if (kind == "network" and row.get("dest_ip")
                and re.search(r"\b(?:portable|remote support|remote assistance)\b", command)):
            return "An interactive support or portable session connected to a host. Verify authorization."
    return None


def review_reason(answer: Answer, events: list[dict], anchor: str | None) -> str | None:
    if not anchor or answer.verdict not in ("BENIGN", "MALICIOUS"):
        return None
    starts = [e for e in events if e["event_type"] == "process"]
    roots = [e for e in starts if e.get("process_guid") == anchor]
    if len(roots) != 1:
        return None
    root = roots[0]
    image = ntpath.basename(root.get("image") or "").casefold()
    command = (root.get("command_line") or "").casefold()
    parents = {e.get("process_guid"): ntpath.basename(e.get("image") or "").casefold()
               for e in starts if e.get("process_guid")}
    parent = parents.get(root.get("parent_process_guid"))
    tree = {anchor}
    while True:
        children = {e["process_guid"] for e in starts if e.get("process_guid")
                    and e.get("parent_process_guid") in tree}
        if children <= tree:
            break
        tree.update(children)
    related = [e for e in events if e.get("process_guid") in tree]
    activity = {e["event_type"] for e in related}
    if "thread" in activity or any(t.id.startswith(("T1003", "T1055")) and
                                  any(e["ref"] in t.events for e in related) for t in answer.techniques):
        return None

    # Windows net can delegate an unchanged query to its net1 helper.
    # A different executable, argument change or grandchild is a separate action.
    delegated = [e for e in starts if e.get("parent_process_guid") == anchor]
    same_query = (
        image == "net.exe" and len(tree) == 2 and len(delegated) == 1
        and (delegated[0].get("image") or "").casefold() ==
        ntpath.join(ntpath.dirname(root["image"]), "net1.exe").casefold()
        and (delegated[0].get("command_line") or "").casefold().split()[1:] == command.split()[1:]
    )
    if (len(tree) == 1 or same_query) and not activity.intersection({"file", "registry"}):
        if (image in _DISCOVERY and re.search(_DISCOVERY[image], command)
                and not re.search(r"\s/(?:add|delete|active|passwordchg|expires)\b|\b(?:call|create|set|delete)\b", command)
                and not any(c in command for c in "&|<>")
                and not (image in {"net.exe", "net1.exe"} and
                         re.search(r"\suser\s+[^/\s]+\s+[^/\s]+", command))):
            return "Discovery can be legitimate inventory. The alerted process has no recorded follow-on change."

    if answer.verdict == "BENIGN":
        if reason := _review_boundary(command, parent, related):
            return reason
        if parent in _DOCUMENT | {"wscript.exe", "cscript.exe"} and activity & {"network", "dns"}:
            return "A document or script launched a process with network activity. Review its destination."
        return None

    if (len(tree) == 1 and image in _ADMIN and re.search(_ADMIN[image], command)
            and not _RISK.search(command) and "file" not in activity):
        if image == "wevtutil.exe" and re.search(r"\s(?:cl|clear-log)\b|/e:false", command):
            return None
        if any(t.id.startswith(("T1486", "T1105", "T1547")) for t in answer.techniques):
            return None
        return "An administrative tool ran without a confirmed payload or child process. Verify authorization."

    if len(tree) == 1 and not _RISK.search(command.partition(" ")[2]):
        if parent in _DOCUMENT and len(related) == 2 and activity & {"file", "network", "dns"}:
            return "An unusual document child has one observed action. Malicious intent remains unconfirmed."
        if activity == {"process", "module"} and len(related) == 2 and parent:
            return "A single module load does not establish the library's provenance."
    return None


def calibrate(answer, events, anchor):
    reason = review_reason(answer, events, anchor)
    if not reason:
        return answer, None
    reviewed = EnforcedAnswer(**{**answer.model_dump(), "verdict": "SUSPICIOUS",
                                 "confidence": None, "summary": ""})
    return reviewed, reason


def confidence_summary(rows):
    """Reliability of top-verdict confidence. Missing confidence is never imputed."""
    pairs = [(confidence, correct) for confidence, correct in rows if confidence is not None]
    bins = []
    for i in range(5):
        subset = [(p, y) for p, y in pairs if min(int(p * 5), 4) == i]
        if subset:
            bins.append(dict(lower=i / 5, count=len(subset),
                             confidence=sum(p for p, _ in subset) / len(subset),
                             accuracy=sum(y for _, y in subset) / len(subset)))
    return dict(total=len(rows), scored=len(pairs), bins=bins,
                brier=sum((p-y)**2 for p, y in pairs)/len(pairs) if pairs else None,
                ece=sum(b["count"] * abs(b["confidence"]-b["accuracy"]) for b in bins)/len(pairs)
                if pairs else None)
