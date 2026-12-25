import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { LivePanel } from "./LivePanel";
import { controlEvaluation } from "@/lib/api";

const job = { state: "quota", completed: 12, total: 56, partial: 3, responses: 33,
  repairs: 5, model: "Nemotron", policy: "classic", limit: "50", can_control: true };
vi.mock("@/lib/api", () => ({
  getLiveEvaluation: async () => job,
  controlEvaluation: vi.fn(async () => ({ ...job, state: "paused" })),
}));

it("pauses a waiting evaluation without discarding progress", async () => {
  render(<LivePanel userId="operator" />);
  fireEvent.click(await screen.findByText("Pause evaluation"));
  expect(await screen.findByText("Paused manually")).toBeInTheDocument();
  expect(controlEvaluation).toHaveBeenCalledWith("pause");
  expect(screen.getByRole("progressbar")).toHaveAttribute("value", "12");
});
