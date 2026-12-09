import { render } from "@testing-library/svelte";
import { describe, expect, it } from "vitest";
import StackedBars from "./StackedBars.svelte";

const point = {
  label: "2026-11-20T00:00:00Z",
  values: { critical: 1, high: 2, medium: 0, low: 0, unknown: 0 },
};

describe("StackedBars", () => {
  it("writes the full scanner name above every bar", () => {
    const { container } = render(StackedBars, {
      series: [
        { name: "Grype", points: [point] },
        { name: "Trivy", points: [point] },
      ],
    });
    expect(
      [...container.querySelectorAll(".bar-name")].map((n) => n.textContent),
    ).toEqual(["Grype", "Trivy"]);
  });

  it("names no bar of a single scanner", () => {
    const { container } = render(StackedBars, {
      series: [{ name: "Trivy", points: [point] }],
    });
    expect(container.querySelector(".bar-name")).toBeNull();
  });
});
