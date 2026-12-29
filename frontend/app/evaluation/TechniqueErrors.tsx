import { useState } from "react";
import type { EvaluationResults } from "@/lib/api";

type Mode = "baseline" | "guarded";

function errors(result: EvaluationResults, mode: Mode) {
  if (!result.scenarios?.length) return null;
  const key = (capture: string, name: string) => JSON.stringify([capture, name]);
  const labels = new Map(result.scenarios.map(s => [key(s.capture, s.name), s]));
  const rows = result.arms[mode].scenarios;
  if (rows.length !== labels.size || labels.size !== result.scenarios.length) return null;
  const differences = [];
  let missed = 0, extra = 0;
  for (const row of rows) {
    const id = key(row.capture, row.scenario);
    const label = labels.get(id);
    if (!label?.accepted_techniques || !label.expected_techniques ||
        row.techniques.length !== result.repeats_done) return null;
    labels.delete(id);
    const required = new Set(label.expected_techniques);
    const allowed = new Set([...required, ...label.accepted_techniques]);
    for (const [index, prediction] of row.techniques.entries()) {
      const actual = new Set(prediction);
      const missing = [...required].filter(t => !actual.has(t)).sort();
      const unexpected = [...actual].filter(t => !allowed.has(t)).sort();
      missed += missing.length;
      extra += unexpected.length;
      if (missing.length || unexpected.length) {
        differences.push({ id: id + index, capture: row.capture, name: row.scenario,
          repeat: index + 1, missing, unexpected });
      }
    }
  }
  return { missed, extra, differences };
}

export function TechniqueErrors({ result }: { result: EvaluationResults }) {
  const [mode, setMode] = useState<Mode>("guarded");
  const [query, setQuery] = useState("");
  const data = errors(result, mode);
  if (!data || !result.repeats_done) return null;
  const rows = data.differences.filter(r =>
    [r.capture, r.name, ...r.missing, ...r.unexpected].join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  return (
    <details className="rounded-xl border border-line bg-surface p-5 text-sm">
      <summary className="cursor-pointer font-medium">
        ATT&CK errors · {mode === "guarded" ? "Guarded" : "First draft"} · {data.missed} missed · {data.extra} extra
      </summary>
      <p className="my-3 text-ink-secondary">Exact IDs per run. Optional techniques do not count as errors.</p>
      <div className="flex flex-wrap gap-3">
        <select aria-label="Answer stage" className="rounded border border-line bg-surface p-2"
          value={mode} onChange={e => setMode(e.target.value as Mode)}>
          <option value="guarded">Guarded</option>
          <option value="baseline">First draft</option>
        </select>
        <input type="search" aria-label="Filter technique errors" placeholder="Technique ID, capture or scenario"
          className="min-w-0 flex-1 rounded border border-line bg-surface p-2"
          value={query} onChange={e => setQuery(e.target.value)} />
      </div>
      <div className="mt-3 overflow-x-auto">
        {rows.length ? <table className="w-full text-left">
          <thead><tr><th>Capture / scenario</th>{result.repeats_done > 1 && <th>Run</th>}
            <th>Missed</th><th>Extra</th></tr></thead>
          <tbody>{rows.map(r => <tr key={r.id} className="border-t border-line align-top">
            <td className="py-2 pr-4"><span className="text-ink-secondary">{r.capture}</span><br />{r.name}</td>
            {result.repeats_done > 1 && <td className="py-2 pr-4">{r.repeat}</td>}
            <td className="py-2 pr-4 font-mono">{r.missing.join(", ") || "—"}</td>
            <td className="py-2 font-mono">{r.unexpected.join(", ") || "—"}</td>
          </tr>)}</tbody>
        </table> : <p role="status">{data.differences.length ? "No matching errors." : "No technique errors."}</p>}
      </div>
    </details>
  );
}
