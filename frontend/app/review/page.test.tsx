import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import * as api from "./api";
import ReviewPage from "./page";

vi.mock("@/lib/useRequireAuth", () => ({useRequireAuth: () => ({status: "authenticated"})}));
vi.mock("./api", () => ({
  queue: vi.fn(), inspect: vi.fn(), decide: vi.fn(), jobStatus: vi.fn(), start: vi.fn(), control: vi.fn(),
}));
const candidate: api.Item = {
  id:"a", host:"workstation", image:"test.exe", status:"pending", source:"lab.zip",
  flags:[], recording_techniques:["T1047"], indicator_matches:[],
};
const q: api.Queue = {items:[candidate, {...candidate,id:"b",status:"pilot"}],can_control:true,
  revision:"v1",provider:"ollama",model:"test-model"};
const idle: api.Job = {state:"idle",id:"",model:"",cohort:"pilot",total:0,completed:0};
beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(api.queue).mockResolvedValue(q);
  vi.mocked(api.jobStatus).mockResolvedValue(idle);
  vi.mocked(api.inspect).mockResolvedValue({...candidate,revision:"v1",risk:false,decision:null,
    anchor_process_guid:"guid",command:"test command",time:"today",metadata:[],
    events:[{event_type:"process",ref:"e1",ts:"today",process_guid:"guid",command_line:"test command"}]});
  vi.mocked(api.decide).mockImplementation(async (_id,_rev,change) => change);
});

it("keeps a decision draft while inspecting evidence and submits explicit labels", async () => {
  render(<ReviewPage/>);
  fireEvent.change(await screen.findByLabelText("Expected verdict"),{target:{value:"SUSPICIOUS"}});
  fireEvent.change(screen.getByLabelText("Evidence and rationale"),{target:{value:"Reviewed process context"}});
  fireEvent.click(screen.getByText("Evidence (1)"));
  expect(screen.getAllByText("e1")[0]).toBeInTheDocument();
  fireEvent.click(screen.getByText("Decision"));
  fireEvent.click(screen.getByText("Approve"));
  await waitFor(() => expect(api.decide).toHaveBeenCalledWith("a","v1",expect.objectContaining({
    status:"approved",verdict:"SUSPICIOUS",techniques:[],reason:"Reviewed process context",
  })));
});
it("requires an explicit launch with the visible cohort size and repeats", async () => {
  vi.mocked(api.start).mockResolvedValue({...idle,state:"running",total:3});
  render(<ReviewPage/>);
  fireEvent.click(await screen.findByText("Run evaluation"));
  fireEvent.change(screen.getByLabelText("Repeats"),{target:{value:"3"}});
  expect(api.start).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("Start 3 scenario runs"));
  expect(await screen.findByText("Stop run")).toBeInTheDocument();
  expect(api.start).toHaveBeenCalledWith("v1","pilot",3,"test-model");
});
it("keeps raw evidence and controls out of the read-only view",async () => {
  vi.mocked(api.queue).mockResolvedValue({...q, can_control:false});
  render(<ReviewPage/>);
  await screen.findByText(/Only the evaluation operator/);
  expect(api.inspect).not.toHaveBeenCalled();
  expect(screen.queryByText("Run evaluation")).toBeNull();
});

it("resumes the selected job and can pause it again", async () => {
  const paused = {...idle, id:"frozen", state:"paused", completed:2, total:17};
  vi.mocked(api.jobStatus).mockResolvedValue(paused);
  vi.mocked(api.control).mockResolvedValue({...paused, state:"running"});
  render(<ReviewPage/>);
  fireEvent.click(await screen.findByText("Resume"));
  expect(api.control).toHaveBeenCalledWith("frozen","resume");
  fireEvent.click(await screen.findByText("Pause"));
  expect(api.control).toHaveBeenCalledWith("frozen","pause");
  expect(api.start).not.toHaveBeenCalled();
});

it("waits for the provider quota reset before enabling resume", async () => {
  vi.mocked(api.jobStatus).mockResolvedValue({...idle, state:"quota", reset:Date.now()/1000+120});
  render(<ReviewPage/>);
  expect(await screen.findByText("Resume")).toBeDisabled();
});
