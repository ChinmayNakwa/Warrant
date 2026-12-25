"use client";

import { useEffect, useState } from "react";
import { controlEvaluation, getLiveEvaluation, type LiveEvaluation } from "@/lib/api";

const labels: Record<string, string> = {
  quota: "Waiting for free quota", blocked: "Provider blocked", running: "Running",
  paused: "Paused manually", pausing: "Finishing current request", ready: "Ready to resume",
  complete: "Complete",
};

export function LivePanel({ userId }: { userId: string }) {
  const [job, setJob] = useState<LiveEvaluation>();
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let mounted = true;
    async function poll() {
      try {
        const next = await getLiveEvaluation();
        if (mounted) { setJob(next); setError(false); }
      } catch { if (mounted) setError(true); }
    }
    void poll();
    const timer = setInterval(poll, 15000);
    return () => { mounted = false; clearInterval(timer); };
  }, []);
  if (!job || job.state === "inactive") return error ? <p>Live status unavailable. Retrying…</p> : null;
  const resume = job.state === "paused" || job.state === "ready";
  async function toggle() {
    setBusy(true);
    try {
      setJob(await controlEvaluation(resume ? "resume" : "pause"));
      setError(false);
    } catch { setError(true); } finally { setBusy(false); }
  }
  return (
    <section className="rounded-xl border border-line bg-surface p-5" aria-label="Live evaluation">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-ink">{labels[job.state]}</h2>
          <p className="break-all text-sm text-ink-muted">{job.model} · {job.policy} repair</p>
        </div>
        <strong className="text-2xl tabular-nums">{job.completed} / {job.total}</strong>
      </div>
      <progress className="my-4 h-2 w-full accent-teal-600" value={job.completed} max={job.total} aria-label="Cases completed" />
      <div className="flex flex-wrap gap-x-6 gap-y-2 text-sm text-ink-secondary">
        <span>{job.partial} partial cases</span><span>{job.responses} saved responses</span>
        <span>{job.repairs} repair calls</span>
        {job.limit && <span>Provider limit {job.limit}</span>}
      </div>
      {job.remaining_minutes != null && job.completed < job.total &&
        <p className="mt-3 text-sm">About {job.remaining_minutes} minutes of inference left, excluding quota waits.</p>}
      {job.reset && <p className="mt-3 text-sm">Quota reset · {new Date(job.reset * 1000).toLocaleString()}</p>}
      {job.state !== "complete" && (job.can_control ?
        <button className="mt-4 rounded-lg border border-line px-4 py-2 text-sm font-medium disabled:opacity-50"
          disabled={busy || job.state === "pausing" || job.state === "blocked"} onClick={toggle}>
          {resume ? "Resume evaluation" : "Pause evaluation"}
        </button> :
        <details className="mt-3 text-xs text-ink-muted"><summary>Read-only access</summary>
          The server owner can enable controls for this account by setting WARRANT_EVALUATION_OPERATOR={userId} and restarting the backend.
        </details>)}
      {error && <p role="alert">Unable to update the evaluation. Retrying status shortly.</p>}
    </section>
  );
}
