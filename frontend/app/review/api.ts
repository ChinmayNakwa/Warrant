import { apiFetch } from "@/lib/api";

export type Cohort = "pilot" | "approved";
export type Status = Cohort | "rejected" | "pending";
export type Item = {
  id: string; image: string; host: string; status: Status; source: string;
  flags: string[]; recording_techniques: string[]; indicator_matches: string[];
};
export type Queue = {
  items: Item[]; revision: string; can_control: boolean; model: string | null; provider: string;
};
export type Change = {
  status: Exclude<Status, "pending">; reason: string; verdict: string | null;
  techniques: string[]; accepted: string[];
};
export type Evidence = Record<string, string | number | null> & {
  ref: string; event_type: string; ts: string; process_guid: string | null;
};
export type Detail = Item & {
  decision: (Change & { reviewer: string }) | null; events: Evidence[]; revision: string;
  risk: boolean; anchor_process_guid: string; command: string; time: string;
  metadata: { id: string; techniques: string[] }[];
};
export type Job = {
  id: string; state: string; total: number; completed: number; failed?: number; reset?: number; reason?: string;
  model: string; cohort: Cohort;
};

const base = "/api/review";
export const queue = () => apiFetch<Queue>(base);
export const inspect = (id: string) => apiFetch<Detail>(base + "/candidate/" + id);
export const decide = (id: string, revision: string, change: Change) =>
  apiFetch<Change>(base + "/candidate/" + id, {
    method: "PUT", body: JSON.stringify({ ...change, revision }),
  });
export const jobStatus = () => apiFetch<Job>(base + "/run");
export const start = (revision: string, cohort: Cohort, repeats: number, model: string) =>
  apiFetch<Job>(base + "/run", { method: "POST", body: JSON.stringify({ revision, cohort, repeats, model }) });
export const control = (id: string, action: "pause" | "resume" | "retry" | "stop") =>
  apiFetch<Job>(base + "/run/" + id + "/" + action, { method: "POST" });
