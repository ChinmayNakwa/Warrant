"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ArrowRight, Check, ChevronLeft, ChevronRight, Play, Search, ShieldAlert } from "lucide-react";
import { toast } from "sonner";
import { PageHeader, PageShell } from "@/components/PageShell";
import { useRequireAuth } from "@/lib/useRequireAuth";
import * as api from "./api";

const panel = "min-w-0 rounded-xl border border-line bg-surface";
const field = "rounded-lg border border-line-strong bg-surface px-3 py-2 text-sm text-ink";
const primary = "inline-flex items-center justify-center gap-2 rounded-lg bg-accent px-4 py-2 text-sm font-medium text-on-accent disabled:opacity-45";
const muted = "text-xs text-ink-muted";
const errorText = (e: unknown) => e instanceof Error ? e.message : "Request failed. Try again.";
const states = ["pending", "pilot", "approved", "rejected"] as const;
const pageSize = 8;
const count = (q: api.Queue, status: api.Status) => q.items.filter(i => i.status === status).length;

function RunPanel({ q }: { q: api.Queue }) {
  const [job, setJob] = useState<api.Job>();
  const [cohort, setCohort] = useState<api.Cohort>("pilot");
  const [repeats, setRepeats] = useState(1);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(0);
  const [waiting, setWaiting] = useState("");
  const [open, setOpen] = useState(false);
  useEffect(() => {
    let active = true;
    async function poll() {
      try {
        const j = await api.jobStatus();
        if (active) {
          setJob(j);
          setNow(Date.now());
          if (!["starting", "running"].includes(j.state)) setWaiting("");
        }
      } catch (e) { if (active) setError(errorText(e)); }
    }
    void poll();
    const timer = setInterval(poll, 4000);
    return () => { active = false; clearInterval(timer); };
  }, []);
  const running = job && ["starting", "running"].includes(job.state);
  const size = count(q, cohort);
  const resumable = job && ["paused", "quota", "failed"].includes(job.state);
  const quotaBlocked = Boolean(job?.reset && job.reset * 1000 > now);
  async function submit(action: "pause" | "resume" | "retry" | "stop" | "start") {
    setBusy(true);
    setError("");
    try {
      if (action !== "start" && job) {
        const updated = await api.control(job.id, action);
        setJob(updated);
        if (["stop", "pause"].includes(action) && ["starting","running"].includes(updated.state))
          setWaiting(action === "pause" ? "Pausing…" : "Stopping…");
      } else if (q.model) {
        setJob(await api.start(q.revision, cohort, repeats, q.model));
        setOpen(false);
      }
    } catch (e) { setError(errorText(e)); } finally { setBusy(false); }
  }
  return <section className={panel + " p-4 text-sm"} aria-label="OTRF evaluation">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 className="font-semibold">{running ? "Evaluation in progress" : "OTRF evaluation"}</h2>
        <p className={muted + " mt-1 break-all"}>{q.provider} · {q.model || "No model configured"}</p>
      </div>
      {q.can_control && (running || resumable ? <div className="flex flex-wrap gap-2">
        {waiting ? <span role="status">{waiting}</span> : <>
          {running && <button className={field} disabled={busy} onClick={() => submit("pause")}>Pause</button>}
          {resumable && <button className={primary} disabled={busy || quotaBlocked}
            onClick={() => submit(job.state === "failed" ? "retry" : "resume")}>
            {job.state === "failed" ? "Retry" : "Resume"}
          </button>}
          <button className={field} disabled={busy} onClick={() => submit("stop")}>Stop run</button>
        </>}
      </div> :
        <button className={primary} aria-expanded={open} onClick={() => setOpen(!open)}><Play size={14}/> {open ? "Close setup" : "Run evaluation"}</button>)}
    </div>
    {job && job.state !== "idle" && <div aria-live="polite" className="mt-3 flex flex-wrap items-center gap-3">
      <span className="capitalize">{job.cohort} · {job.state}</span>
      <progress aria-label="Evaluation progress" className="h-2 accent-accent" max={job.total} value={job.completed}/>
      <span>{job.completed} / {job.total}</span>
      {job.state === "complete" && <><span>{job.failed} failed</span><Link className="text-accent underline" href="/evaluation">View results</Link></>}
      {job.state === "quota" && job.reset && <span>Quota reset · {new Date(job.reset * 1000).toLocaleString()}</span>}
      {job.state === "failed" && <span role="alert">{job.reason} Check the server’s review/runner.log for details.</span>}
    </div>}
    {open && !running && !resumable && <div className="mt-4 space-y-3 border-t border-line pt-4">
      <div className="flex flex-wrap items-end gap-4">
        <label>Cohort<select className={field + " ml-2"} value={cohort} onChange={e => setCohort(e.target.value as api.Cohort)}>
          <option value="pilot">Pilot ({count(q,"pilot")})</option><option value="approved">Approved ({count(q,"approved")})</option>
        </select></label>
        <label>Repeats<select className={field + " ml-2"} value={repeats} onChange={e => setRepeats(Number(e.target.value))}>
          {[1,2,3,4,5].map(n => <option key={n}>{n}</option>)}
        </select></label>
      </div>
      <p className="text-ink-secondary">Sends evidence from {size} cases to {q.provider}. Repairs may add billable requests. Pilot labels are provisional.</p>
      <button className={primary} onClick={() => submit("start")} disabled={busy || !job || !size || !q.model}>Start {size * repeats} scenario runs</button>
    </div>}
    {error && <p className="mt-2 text-red-600" role="alert">{error}</p>}
  </section>;
}

function Events({ data }: { data: api.Detail }) {
  const [filter, setFilter] = useState("");
  const events = data.events.filter(e => JSON.stringify(e).toLowerCase().includes(filter.toLowerCase()));
  return <div className="mt-4">
    <input className={field + " w-full"} aria-label="Search events" placeholder="Search events, paths or GUIDs" value={filter} onChange={e => setFilter(e.target.value)}/>
    <div className="mt-3 max-h-[30rem] overflow-y-auto">
      {events.map(e => <details key={e.ref} className="border-b border-line py-2">
        <summary className="cursor-pointer break-all text-xs">
          <span className="font-mono text-accent">{e.ref}</span> · {e.ts} · <strong>{e.event_type}</strong>
          {e.process_guid === data.anchor_process_guid && " · Anchor"}
          <div className="mt-1 line-clamp-2 text-ink-secondary">{e.command_line || e.target_object || e.dest_ip || e.image}</div>
        </summary>
        <dl className="mt-2 rounded-lg bg-sunken p-3 font-mono text-xs">
          {Object.entries(e).filter(([,v]) => v != null).map(([k,v]) => <div className="mb-1 break-all" key={k}><dt className="text-ink-muted">{k}</dt><dd>{v}</dd></div>)}
        </dl>
      </details>)}
      {!events.length && <p className="py-4">No matching events.</p>}
    </div>
  </div>;
}

const ids = (s: string) => s.toUpperCase().split(/[,\s]+/).filter(Boolean);

function DecisionForm({ data, saved }: { data: api.Detail; saved: () => void }) {
  const existing = data.decision;
  const [verdict, setVerdict] = useState(existing?.verdict ?? "");
  const [reason, setReason] = useState(existing?.reason ?? "");
  const [required, setRequired] = useState(existing?.techniques.join(", ") ?? "");
  const [optional, setOptional] = useState(existing?.accepted.join(", ") ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const negative = ["BENIGN","INSUFFICIENT_EVIDENCE"].includes(verdict);
  const blocked = busy || reason.trim().length < 12;
  async function save(status: api.Change["status"]) {
    setBusy(true);
    setError("");
    try {
      const reject = status === "rejected";
      await api.decide(data.id, data.revision, {status, reason, verdict: reject ? null : verdict,
        techniques: reject || negative ? [] : ids(required), accepted: reject || negative ? [] : ids(optional)});
      toast.success("Decision saved");
      saved();
    } catch (e) { setError(errorText(e)); } finally { setBusy(false); }
  }
  return <div className="mt-4 space-y-3 text-sm">
    <label className="block">Expected verdict
      <select className={field + " mt-1 w-full"} value={verdict} onChange={e => setVerdict(e.target.value)}>
        <option value="">Select a verdict</option>
        {["BENIGN","SUSPICIOUS","MALICIOUS","INSUFFICIENT_EVIDENCE"].map(v => <option key={v} value={v}>{v.replaceAll("_"," ")}</option>)}
      </select>
    </label>
    {!negative && <div className="grid gap-3 sm:grid-cols-2">
      <label>Required techniques<input className={field + " mt-1 w-full"} value={required} placeholder="Comma-separated IDs" onChange={e => setRequired(e.target.value)}/></label>
      <label>Also accepted<input className={field + " mt-1 w-full"} value={optional} placeholder="Optional IDs" onChange={e => setOptional(e.target.value)}/></label>
    </div>}
    <label className="block">Evidence and rationale
      <textarea className={field + " mt-1 w-full"} value={reason} rows={3} maxLength={1500} placeholder="Which events support your decision?" onChange={e => setReason(e.target.value)}/>
    </label>
    <p className={muted}>Minimum 12 characters. Approve only after independent evidence review.</p>
    {error && <p role="alert" className="text-red-600">{error}</p>}
    <div className="flex flex-wrap gap-2">
      <button className={primary} disabled={blocked || !verdict || data.risk} onClick={() => save("approved")}><Check size={16}/> Approve</button>
      <button className={field + " disabled:opacity-45"} disabled={blocked || !verdict || data.risk} onClick={() => save("pilot")}>Save as pilot</button>
      <button className={field + " text-red-600 disabled:opacity-45"} disabled={blocked} onClick={() => save("rejected")}>Reject</button>
    </div>
  </div>;
}

function Inspector({ item, saved }: { item: api.Item; saved: () => void }) {
  const [data, setData] = useState<api.Detail>();
  const [error, setError] = useState("");
  const [show, setShow] = useState(false);
  useEffect(() => {
    let active = true;
    api.inspect(item.id).then(d => { if (active) setData(d); }).catch(e => { if (active) setError(errorText(e)); });
    return () => { active = false; };
  }, [item.id]);
  if (error) return <p className="p-5" role="alert">{error}</p>;
  if (!data) return <p className="p-5">Loading evidence…</p>;
  return <div className="min-w-0 p-5">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h2 className="break-all text-lg font-semibold">{data.image}</h2>
      <span className="rounded-full bg-accent-soft px-3 py-1 text-xs capitalize text-accent">{data.decision?.status ?? "pending"}</span>
    </div>
    <p className={muted + " mt-1 break-all"}>{data.host} · {data.time}</p>
    <p className={muted + " mt-1 break-all font-mono"}>{data.anchor_process_guid}</p>
    <pre className="my-4 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-sunken p-3 text-xs leading-5">{data.command || "No command line recorded"}</pre>
    <div className="space-y-1 text-xs text-ink-secondary">
      <p className="break-all">{data.source.split("/").pop()} · {data.metadata.map(m => m.id).join(", ")}</p>
      <p>Recording mapping · <strong>{data.recording_techniques.join(", ") || "Unavailable"}</strong></p>
      <p>Indicator matches · {data.indicator_matches.join(", ") || "None"}</p>
      {data.flags.map(f => <p key={f} className="flex items-center gap-1"><ShieldAlert size={14}/>{f.replaceAll("_"," ")}</p>)}
      {data.risk && <p role="alert" className="text-red-600">Possible credential or technique ID in evidence. Exclude from scoring.</p>}
    </div>
    <div className="mt-5 flex gap-5 border-b border-line text-sm">
      {["Decision", "Evidence (" + data.events.length + ")"].map((label,i) =>
        <button key={label} className={"border-b-2 pb-2 " + (show === Boolean(i) ? "border-accent font-medium text-accent" : "border-transparent text-ink-muted")} onClick={() => setShow(Boolean(i))}>{label}</button>)}
    </div>
    <div hidden={show}><DecisionForm data={data} saved={saved}/></div>
    {show && <Events data={data}/>}
  </div>;
}

function Workspace({ q, refresh }: { q: api.Queue; refresh: () => void }) {
  const [status, setStatus] = useState<api.Status>("pending");
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("");
  const [index, setIndex] = useState(0);
  const items = q.items.filter(i => i.status === status &&
    [i.image, i.host, i.source, i.id, ...i.recording_techniques].join(" ").toLowerCase().includes(query.trim().toLowerCase()) &&
    (!filter || (filter === "match" ? i.indicator_matches.length > 0 : i.flags.some(f => f.startsWith(filter)))));
  const pos = Math.min(index, Math.max(0, items.length - 1));
  const start = Math.floor(pos / pageSize) * pageSize;
  const item = items[pos];
  const pending = count(q,"pending");
  return <>
    <section aria-label="Review progress" className={panel + " overflow-hidden"}>
      <div className="grid grid-cols-2 sm:grid-cols-4">
        {states.map(s => <button key={s} aria-pressed={s === status} className={"border-b-2 px-5 py-3 text-left " + (s === status ? "border-accent bg-accent-soft text-accent" : "border-transparent hover:bg-sunken")} onClick={() => {setStatus(s); setIndex(0);}}>
          <span className="block text-xs font-medium capitalize">{s}</span>
          <strong className="text-2xl tabular-nums">{count(q,s).toLocaleString()}</strong>
        </button>)}
      </div>
      <div className="flex items-center gap-4 border-t border-line px-5 py-3">
        <progress aria-label="Reviewed candidates" className="h-1.5 min-w-0 flex-1 accent-accent" value={q.items.length-pending} max={q.items.length || 1}/>
        <span className={muted}>{q.items.length-pending} of {q.items.length.toLocaleString()} reviewed</span>
      </div>
    </section>
    <RunPanel q={q}/>
    <div className="grid items-start gap-4 lg:grid-cols-[minmax(18rem,2fr)_minmax(0,3fr)]">
      <section className={panel} aria-label="Candidate queue">
        <div className="space-y-3 p-4">
          <div className="flex items-center justify-between"><h2 className="font-medium">Review queue</h2><span className={muted}>{items.length} matches</span></div>
          <div className="relative">
            <Search className="absolute left-3 top-3 text-ink-muted" size={15}/>
            <input className={field + " w-full pl-9"} aria-label="Search candidates" placeholder="Process, host, source or ID" value={query} onChange={e => {setQuery(e.target.value); setIndex(0);}}/>
          </div>
          <select className={field + " w-full"} aria-label="Evidence filter" value={filter} onChange={e => {setFilter(e.target.value); setIndex(0);}}>
            <option value="">All evidence</option><option value="match">Indicator matches</option>
            <option value="manual_evidence_check">Manual evidence check</option>
            <option value="missing_mapping">Missing mapping</option><option value="missing_indicator">Missing indicator</option>
            <option value="incompatible">Incompatible technique</option><option value="possible_secret">Possible secret</option>
            <option value="technique_id_in_telemetry">Technique ID in telemetry</option>
          </select>
        </div>
        {items.slice(start,start+pageSize).map((i,n) => <button key={i.id} aria-pressed={item.id === i.id} onClick={() => setIndex(start+n)}
          className={"flex w-full items-center gap-3 border-t border-line px-4 py-3 text-left " + (item.id === i.id ? "bg-accent-soft text-accent" : "hover:bg-sunken")}>
          <span className="min-w-0 flex-1">
            <span className="block truncate text-sm font-medium">{i.image}</span>
            <span className={"block truncate " + muted}>{i.host} · {i.recording_techniques.join(", ") || "Unmapped"}</span>
            <span className={"block truncate " + muted}>{i.source.split("/").pop()?.replace(".zip","")}</span>
          </span>
          {item.id === i.id && <ArrowRight size={16}/>}
        </button>)}
        {items.length > 0 && <div className="flex items-center justify-between border-t border-line p-3 text-xs">
          <button aria-label="Previous page" className="p-2 disabled:opacity-30" disabled={!start} onClick={() => setIndex(start-pageSize)}><ChevronLeft size={16}/></button>
          {start+1}–{Math.min(items.length,start+pageSize)} of {items.length}
          <button aria-label="Next page" className="p-2 disabled:opacity-30" disabled={start+pageSize>=items.length} onClick={() => setIndex(start+pageSize)}><ChevronRight size={16}/></button>
        </div>}
      </section>
      <section className={panel} aria-label="Review candidate">
        {!q.can_control ? <p className="p-5 text-sm">Only the evaluation operator can inspect telemetry, save decisions and start runs.</p> :
          item ? <Inspector key={item.id + q.revision} item={item} saved={refresh}/> :
          <p className="p-6 text-sm">{q.items.length ? "No candidates match this view." : "Stage the OTRF archives to populate the queue."}</p>}
      </section>
    </div>
  </>;
}

export default function ReviewPage() {
  const { status } = useRequireAuth();
  const [q, setQueue] = useState<api.Queue>();
  const [error, setError] = useState("");
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    if (status !== "authenticated") return;
    let active = true;
    api.queue().then(data => { if (active) {setQueue(data); setError("");} })
      .catch(e => { if (active) setError(errorText(e)); });
    return () => { active = false; };
  }, [status, revision]);
  const refresh = () => setRevision(n => n+1);
  if (status !== "authenticated") return null;
  return <PageShell width="wide">
    <PageHeader title="Ground truth" description="Review Windows process activity against OTRF recordings before adding it to an evaluation.">
      <button className="ml-auto text-sm text-accent" onClick={refresh}>Refresh queue</button>
    </PageHeader>
    {error && <p role="alert">{error}</p>}
    {q ? <Workspace q={q} refresh={refresh}/> : !error && <p role="status">Loading candidates…</p>}
  </PageShell>;
}
