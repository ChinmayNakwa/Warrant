import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import type { EvaluationResults } from "@/lib/api";
import { TechniqueErrors } from "./TechniqueErrors";

const scenarios = ["one", "two"].map(capture => ({
  capture, name: "same", expected_techniques: [capture === "one" ? "T1105" : "T1027"],
  accepted_techniques: ["T1059"],
}));
const baseline = scenarios.map(s => ({
  capture: s.capture, scenario: s.name, techniques: [s.expected_techniques, s.expected_techniques],
}));
const result = { repeats_done: 2, scenarios, arms: {
  baseline: { scenarios: baseline },
  guarded: { scenarios: [baseline[1], { ...baseline[0], techniques: [["T1105"], ["T1059", "T1112", "T1112"]] }] },
} } as EvaluationResults;

it("pairs by capture and name and counts unique nonoptional differences per run", () => {
  render(<TechniqueErrors result={result} />);
  fireEvent.click(screen.getByText(/1 missed · 1 extra/));
  expect(screen.getByText("T1105")).toBeTruthy();
  expect(screen.getByText("T1112")).toBeTruthy();
  expect(screen.getByText("2")).toBeTruthy();
  expect(screen.queryByText("T1059")).toBeNull();
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "two" } });
  expect(screen.getByText("No matching errors.")).toBeTruthy();
  fireEvent.change(screen.getByRole("combobox"), { target: { value: "baseline" } });
  expect(screen.getByText("No technique errors.")).toBeTruthy();
});

it("hides the panel when optional label metadata is unavailable", () => {
  const { container } = render(<TechniqueErrors result={{ ...result, scenarios: undefined }} />);
  expect(container.childElementCount).toBe(0);
});
