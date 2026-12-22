import { render, screen, waitFor, within } from "@testing-library/svelte";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App.svelte";
import type { Cve, History, Lifecycle, Scan } from "./lib/dynamodb";

// Fake data access - no AWS calls
const load = vi.hoisted(() => vi.fn());
vi.mock("./lib/dynamodb", () => ({ load }));

function scan(group: string, vendor: string, scanner: string, total = 2): Scan {
  return {
    sk: `${group}#${vendor}#${scanner}`,
    group,
    group_description: `${group} images`,
    vendor,
    image: `docker.io/${group}:${vendor}`,
    image_description: `${vendor} image`,
    scanner,
    scanner_version: "1.0.0",
    scanner_db: "2026-11-20",
    image_digest: "sha256:0123456789abcdef",
    image_size: 52_400_000,
    image_created: "2026-11-19T00:00:00Z",
    scanned_at: "2026-11-20T00:00:00Z",
    cves_pk: `CVES#${group}#${vendor}#${scanner}`,
    cve_total: total,
    cve_critical: 0,
    cve_high: total,
    cve_medium: 0,
    cve_low: 0,
    cve_fixable: 1,
  };
}

function cve(
  id: string,
  severity: string,
  url = `https://example.com/${id}`,
): Cve {
  return {
    sk: `${id}#pkg`,
    cve_id: id,
    severity,
    description: `<b>${id}</b>`,
    url,
    package_name: "pkg",
    installed_version: "1.0",
    fixed_version: "1.1",
  };
}

// Answers of the fake load(): partition key -> items
function data(partitions: Record<string, unknown[]>) {
  load.mockImplementation(async (pk: string) => partitions[pk] ?? []);
}

// Text of the first cells of every body row of a table
function rows(table: HTMLElement, from: number, cells: number): string[][] {
  return within(table)
    .getAllByRole("row")
    .slice(1)
    .map((row) =>
      within(row)
        .getAllByRole("cell")
        .slice(from, from + cells)
        .map((cell) => cell.textContent?.trim() ?? ""),
    );
}

describe("App", () => {
  beforeEach(() => {
    // The fixtures are from 2026-11-20 - keep them in the default 30-day range
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-11-21T00:00:00Z"));
    load.mockReset();
    location.hash = "";
  });

  afterEach(() => {
    vi.useRealTimers();
    location.hash = "";
  });

  it("shows a message when there are no scans", async () => {
    data({});
    render(App);

    expect(await screen.findByText("No scans yet.")).toBeInTheDocument();
    expect(load).toHaveBeenCalledWith("LATEST");
  });

  it("shows the error when DynamoDB fails", async () => {
    load.mockRejectedValue(new Error("AccessDeniedException"));
    render(App);

    expect(
      await screen.findByText("Error: AccessDeniedException"),
    ).toBeInTheDocument();
  });

  it("lists the groups with the images of one scanner, fewest CVEs first", async () => {
    data({
      LATEST: [
        scan("python", "docker", "trivy", 9),
        scan("python", "chainguard", "trivy", 1),
        scan("python", "chainguard", "grype", 5),
        scan("base", "alpine", "trivy"),
        {
          ...scan("base", "debian", "trivy"),
          scanned_at: "2026-11-21T03:15:00Z",
          image_digest: "unknown",
        },
      ],
    });
    render(App);

    // The newest scan time
    expect(
      await screen.findByText(/^Nov 21, 2026.+3:15\sAM UTC$/),
    ).toBeInTheDocument();
    // Image reference pinned to its digest, without an unknown digest
    expect(
      screen.getByTitle("docker.io/base:alpine@sha256:0123456789abcdef"),
    ).toBeInTheDocument();
    expect(screen.getByTitle("docker.io/base:debian")).toHaveTextContent(
      /^docker\.io\/base:debian$/,
    );
    // No time range on the first page
    expect(screen.queryByLabelText("Range")).not.toBeInTheDocument();
    const python = (
      await screen.findByRole("heading", { name: "python" })
    ).closest("article")!;
    const links = within(python)
      .getAllByRole("link")
      .map((link) => link.getAttribute("href"));
    expect(links).toEqual([
      "#/compare/python",
      "#/image/python/chainguard",
      "https://hub.docker.com/_/python/tags?name=chainguard",
      "#/image/python/docker",
      "https://hub.docker.com/_/python/tags?name=docker",
    ]);
    expect(within(python).getByText("fewest CVEs")).toBeInTheDocument();
    expect(within(python).getAllByText(/52\.4 MB/)).toHaveLength(2);
    expect(screen.getByRole("heading", { name: "base" })).toBeInTheDocument();

    // A click on the row opens the image, unless text is selected in it
    vi.spyOn(window, "getSelection").mockReturnValueOnce({
      toString: () => "docker.io",
    } as Selection);
    await userEvent.click(within(python).getAllByText(/52\.4 MB/)[0]);
    expect(location.hash).toBe("");
    await userEvent.click(within(python).getAllByText(/52\.4 MB/)[0]);
    expect(location.hash).toBe("#/image/python/chainguard");
  });

  it("shows the CVEs of all scanners of an image, safely", async () => {
    location.hash = "#/image/python/docker";
    data({
      LATEST: [
        scan("python", "docker", "trivy"),
        scan("python", "docker", "grype"),
      ],
      "CVES#python#docker#trivy": [
        cve("CVE-2", "LOW"),
        cve("CVE-1", "CRITICAL"),
        cve("CVE-3", "HIGH", "javascript:alert(1)"),
      ],
      "CVES#python#docker#grype": [cve("CVE-1", "HIGH")],
      "LIFECYCLE#python#docker#trivy": [
        {
          sk: "CVE-1#pkg",
          cve_id: "CVE-1",
          package_name: "pkg",
          first_seen: "2026-11-10T00:00:00Z",
        } as Lifecycle,
        {
          sk: "CVE-9#pkg",
          cve_id: "CVE-9",
          severity: "MEDIUM",
          package_name: "old",
          first_seen: "2026-11-13T00:00:00Z",
          fix_seen: "2026-11-14T00:00:00Z",
          removed_at: "2026-11-20T00:00:00Z",
        } as Lifecycle,
        // Removed by an earlier scan: not shown
        {
          sk: "CVE-8#pkg",
          cve_id: "CVE-8",
          package_name: "old",
          first_seen: "2026-11-01T00:00:00Z",
          removed_at: "2026-11-08T00:00:00Z",
        } as Lifecycle,
      ],
    });
    render(App);

    expect(
      await screen.findByRole("heading", { name: "docker.io/python:docker" }),
    ).toBeInTheDocument();
    const [cves, removed] = await screen.findAllByRole("table");
    expect(rows(cves, 1, 2)).toEqual([
      ["CVE-1", "critical"],
      ["CVE-3", "high"],
      ["CVE-2", "low"],
    ]);
    // Found by both scanners, first seen 10 days before the scan
    expect(rows(cves, 6, 3)[0]).toEqual(["GrypeTrivy", "Nov 10, 2026", "10 d"]);
    // Only https URLs become links, scanner text is never rendered as HTML
    expect(
      within(cves)
        .getAllByRole("link")
        .map((link) => link.getAttribute("href")),
    ).toEqual(["https://example.com/CVE-1", "https://example.com/CVE-2"]);

    await userEvent.click(
      screen.getByRole("button", { name: "Details of CVE-1 in pkg" }),
    );
    expect(cves.querySelector("b")).toBeNull();
    expect(within(cves).getByText("<b>CVE-1</b>")).toBeInTheDocument();

    // Removed CVE: 7 days in the image, 6 days from the fix
    expect(rows(removed, 0, 1)).toEqual([["CVE-9"]]);
    expect(rows(removed, 6, 2)).toEqual([["7", "6"]]);
    // Scans before the scanned build was stored: no Docker Hub CVE link
    expect(
      screen.queryByRole("link", { name: "Vendor CVEs" }),
    ).not.toBeInTheDocument();
    expect(screen.queryByText(/Scanned:/)).not.toBeInTheDocument();
  });

  it("shows which build of the image was scanned", async () => {
    location.hash = "#/image/python/docker";
    data({
      LATEST: [
        {
          ...scan("python", "docker", "trivy"),
          image_platform: "linux/arm64",
          image_platform_digest: "sha256:aaaabbbbccccdddd",
        },
      ],
    });
    render(App);

    expect(await screen.findByText(/Scanned:/)).toHaveTextContent(
      "Scanned: the linux/arm64 build aaaabbbbcccc of this image - docker pull --platform linux/arm64 docker.io/python@sha256:0123456789abcdef gets exactly it.",
    );
    const link = screen.getByRole("link", { name: "Vendor CVEs" });
    expect(link).toHaveAttribute(
      "href",
      "https://hub.docker.com/layers/library/python/docker/images/sha256-aaaabbbbccccdddd",
    );
    expect(link).toHaveAttribute(
      "title",
      "CVEs of the scanned image on the vendor's site",
    );
  });

  it("does not show the index digest as the scanned build", async () => {
    location.hash = "#/image/python/docker";
    // docker manifest inspect failed: platform known, build digest not
    data({
      LATEST: [
        {
          ...scan("python", "docker", "trivy"),
          image_platform: "linux/arm64",
          image_platform_digest: "",
        },
      ],
    });
    render(App);

    expect(
      await screen.findByRole("heading", { name: "docker.io/python:docker" }),
    ).toBeInTheDocument();
    expect(screen.queryByText(/Scanned:/)).not.toBeInTheDocument();
  });

  it("links the CVE page of the image vendor", async () => {
    location.hash = "#/image/python/dhi";
    data({
      LATEST: [
        {
          ...scan("python", "dhi", "trivy"),
          image: "dhi.io/python:3",
          image_definition: "image/python/debian-13/3.15",
        },
      ],
    });
    render(App);

    const link = await screen.findByRole("link", { name: "Vendor CVEs" });
    expect(link).toHaveAttribute(
      "href",
      "https://hub.docker.com/hardened-images/catalog/dhi/python/images/python%2Fdebian-13%2F3.15/sha256-0123456789abcdef/vulnerabilities",
    );
    // Only the DHI page is of the scanned digest
    expect(link).toHaveAttribute(
      "title",
      "CVEs of the scanned image on the vendor's site",
    );
  });

  it("says when the vendor CVE page is of another image", async () => {
    location.hash = "#/image/python/chainguard";
    data({
      LATEST: [
        {
          ...scan("python", "chainguard", "trivy"),
          image: "cgr.dev/chainguard/python:latest",
        },
      ],
    });
    render(App);

    expect(
      await screen.findByRole("link", { name: "Vendor CVEs" }),
    ).toHaveAttribute(
      "title",
      "CVEs on the vendor's site - of their latest image, not always the scanned tag",
    );
  });

  it("shows only the last selected image when an earlier answer comes later", async () => {
    let answerSlow: (cves: Cve[]) => void = () => {};
    location.hash = "#/image/a/x";
    load.mockImplementation(async (pk: string) => {
      if (pk === "LATEST") {
        return [scan("a", "x", "trivy"), scan("a", "y", "trivy")];
      }
      if (pk === "CVES#a#x#trivy") {
        return new Promise((resolve) => (answerSlow = resolve));
      }
      return pk === "CVES#a#y#trivy" ? [cve("CVE-FAST", "LOW")] : [];
    });
    render(App);

    await userEvent.click(await screen.findByRole("link", { name: "y" }));
    expect(await screen.findByText("CVE-FAST")).toBeInTheDocument();
    answerSlow([cve("CVE-SLOW", "HIGH")]);
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(screen.queryByText("CVE-SLOW")).not.toBeInTheDocument();
    expect(screen.getByText("CVE-FAST")).toBeInTheDocument();
  });

  it("shows the scan of an earlier day with its pinned digest", async () => {
    location.hash = "#/image/python/docker/2026-11-18";
    const old: History = {
      ...scan("python", "docker", "trivy", 7),
      scanned_at: "2026-11-18T00:00:00Z",
      image_digest: "sha256:old",
      cves_pk: "CVES#old",
    };
    data({
      LATEST: [scan("python", "docker", "trivy")],
      "HISTORY#python": [old],
      "CVES#old": [cve("CVE-OLD", "HIGH")],
    });
    render(App);

    expect(
      await screen.findByText("docker pull docker.io/python@sha256:old"),
    ).toBeInTheDocument();
    expect(await screen.findByText("CVE-OLD")).toBeInTheDocument();
    expect(load).toHaveBeenCalledWith("HISTORY#python", [
      "2026-11-18",
      "2026-11-18~",
    ]);
    expect(screen.getByRole("link", { name: "Latest" })).toHaveAttribute(
      "href",
      "#/image/python/docker",
    );
  });

  it("switches the image of an earlier day with the vendor", async () => {
    location.hash = "#/image/python/docker/2026-11-18";
    const old = (vendor: string, digest: string, at: string): History => ({
      ...scan("python", vendor, "trivy"),
      scanned_at: at,
      image_digest: digest,
      cves_pk: `CVES#${vendor}`,
    });
    data({
      LATEST: [scan("python", "docker", "trivy"), scan("python", "x", "trivy")],
      "HISTORY#python": [
        old("docker", "sha256:docker", "2026-11-18T00:00:00Z"),
        old("x", "sha256:x", "2026-11-18T00:00:00Z"),
        old("x", "sha256:x0", "2026-11-17T00:00:00Z"),
      ],
    });
    render(App);
    expect(
      await screen.findByText("docker pull docker.io/python@sha256:docker"),
    ).toBeInTheDocument();

    await userEvent.click(screen.getByRole("link", { name: "x" }));

    expect(
      await screen.findByText("docker pull docker.io/python@sha256:x"),
    ).toBeInTheDocument();
    // The day list is the history of the new vendor
    await waitFor(() =>
      expect(
        within(screen.getByRole("combobox", { name: "Day" }))
          .getAllByRole("option")
          .map((option) => option.getAttribute("value")),
      ).toContain("2026-11-17"),
    );
  });

  it("warns when the scanners scanned different image versions", async () => {
    location.hash = "#/image/python/docker";
    const latest = [
      scan("python", "docker", "trivy"),
      { ...scan("python", "docker", "grype"), image_digest: "sha256:older" },
    ];
    data({ LATEST: latest });
    const { unmount } = render(App);

    expect(
      await screen.findByText(/scanned different versions of the image/),
    ).toBeInTheDocument();
    unmount();

    location.hash = "#/scanners/python";
    render(App);
    expect(await screen.findByText(/Not comparable/)).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Compare CVEs" }),
    ).not.toBeInTheDocument();
  });

  it("filters the CVEs by severity", async () => {
    location.hash = "#/image/python/docker";
    data({
      LATEST: [scan("python", "docker", "trivy")],
      "CVES#python#docker#trivy": [
        cve("CVE-1", "CRITICAL"),
        cve("CVE-2", "LOW"),
      ],
    });
    render(App);

    await userEvent.click(await screen.findByRole("button", { name: /^low/ }));

    const [cves] = screen.getAllByRole("table");
    expect(rows(cves, 1, 1)).toEqual([["CVE-2"]]);
  });

  it("compares the images of a group over time", async () => {
    location.hash = "#/compare/python";
    const history: History[] = [
      {
        ...scan("python", "docker", "trivy", 5),
        scanned_at: "2026-11-19T00:00:00Z",
        cves_pk: "h1",
      },
    ];
    data({
      LATEST: [
        scan("python", "docker", "trivy"),
        scan("python", "chainguard", "trivy", 0),
      ],
      "HISTORY#python": history,
    });
    render(App);

    expect(
      await screen.findByRole("heading", { name: /^Latest scan/ }),
    ).toBeInTheDocument();
    expect(load).toHaveBeenCalledWith("HISTORY#python", [
      expect.stringMatching(/^\d{4}-\d{2}-\d{2}$/),
      "~",
    ]);
    const [latest] = screen.getAllByRole("table");
    // Fewest CVEs first, delta to the first day of the range
    expect(rows(latest, 3, 3)).toEqual([
      ["0", "1", "0"],
      ["2", "1", "-3"],
    ]);

    // A click on the legend hides the line
    expect(screen.getByLabelText("Range")).toBeInTheDocument();
    const chart = screen.getByRole("img", { name: /^Total CVEs per image/ });
    expect(chart).toHaveAccessibleName(/2 series/);
    const entry = screen.getByRole("button", { name: "docker · Trivy" });
    await userEvent.click(entry);
    expect(entry).toHaveAttribute("aria-pressed", "false");
    expect(chart).toHaveAccessibleName(/1 series/);

    // An earlier day shows the scans of that day only, without Δ
    await userEvent.selectOptions(screen.getByLabelText("Day"), "2026-11-19");
    await screen.findByRole("heading", { name: /^Scan of/ });
    expect(rows(screen.getAllByRole("table")[0], 3, 3)).toEqual([["5", "1"]]);
  });

  it("loads a compared day older than the range by one query", async () => {
    location.hash = "#/compare/python/2026-10-01";
    const old = {
      ...scan("python", "docker", "trivy", 7),
      scanned_at: "2026-10-01T00:00:00Z",
      cves_pk: "old",
    };
    // HISTORY answers only the asked time range
    load.mockImplementation(async (pk: string, range?: [string, string]) =>
      pk === "LATEST"
        ? [scan("python", "docker", "trivy")]
        : pk === "HISTORY#python" &&
            range &&
            old.scanned_at >= range[0] &&
            old.scanned_at <= range[1]
          ? [old]
          : [],
    );
    render(App);

    await screen.findByRole("heading", { name: /^Scan of/ });
    expect(load).toHaveBeenCalledWith("HISTORY#python", [
      "2026-10-01",
      "2026-10-01~",
    ]);
    // Total and fixable of that day, no Δ column
    expect(rows(screen.getAllByRole("table")[0], 3, 3)).toEqual([["7", "1"]]);
    // The loaded day is a picker option, not "(no scans)"
    expect(screen.getByLabelText("Day")).toHaveDisplayValue("Oct 1, 2026");
  });

  it("gives each of the four scanners its own line style", async () => {
    location.hash = "#/compare/python";
    data({
      LATEST: ["aikido", "grype", "trivy", "wizcli"].map((scanner) =>
        scan("python", "docker", scanner),
      ),
      "HISTORY#python": [],
    });
    render(App);

    expect(
      await screen.findByText(
        "solid = Aikido · dashed = Grype · dotted = Trivy · dash-dot = WizCLI",
      ),
    ).toBeInTheDocument();
  });

  it("shares one image cell between the scanner rows of an image", async () => {
    location.hash = "#/compare/python";
    data({
      LATEST: [
        scan("python", "docker", "grype"),
        scan("python", "docker", "trivy"),
      ],
    });
    render(App);

    await screen.findByRole("heading", { name: /^Latest scan/ });
    // Both tables: the image cell spans the Grype and Trivy rows
    for (const table of screen.getAllByRole("table")) {
      const [first, second] = within(table).getAllByRole("row").slice(1);
      expect(within(first).getAllByRole("cell")[0]).toHaveAttribute(
        "rowspan",
        "2",
      );
      expect(within(first).getAllByRole("cell")[1]).toHaveTextContent("Grype");
      expect(within(second).getAllByRole("cell")[0]).toHaveTextContent("Trivy");
    }
  });

  it("shows the fixable CVEs of an image when hovering it", async () => {
    const fix = {
      cve_id: "CVE-FIX",
      severity: "HIGH",
      package_name: "pkg",
      installed_version: "1.0",
      fixed_version: "1.1",
    };
    data({
      LATEST: [
        { ...scan("python", "docker", "trivy"), top_fixable: [fix] },
        // The same CVE from the other scanner is listed once
        {
          ...scan("python", "docker", "grype"),
          top_fixable: [fix],
          cve_fixable: 9,
        },
      ],
    });
    render(App);

    await userEvent.hover(await screen.findByRole("link", { name: "docker" }));

    const popup = await screen.findByRole("tooltip");
    expect(within(popup).getAllByText("CVE-FIX")).toHaveLength(1);
    expect(popup).toHaveTextContent("pkg 1.0 → 1.1");
    // Only LATEST is read - no CVE partition per hover
    expect(load).toHaveBeenCalledTimes(1);
    // The mouse can leave the row and move to the link in the popup
    const all = within(popup).getByRole("link", { name: /show all/ });
    expect(all).toHaveAttribute("href", "#/image/python/docker");
    await userEvent.unhover(screen.getByRole("link", { name: "docker" }));
    await userEvent.hover(all);
    await new Promise((resolve) => setTimeout(resolve, 400));
    expect(screen.getByRole("tooltip")).toBeInTheDocument();
    // Closes after a delay when the mouse leaves
    await userEvent.unhover(all);
    expect(screen.getByRole("tooltip")).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.queryByRole("tooltip")).not.toBeInTheDocument(),
    );
  });

  it("links to all fixable CVEs when the merged list is cut", async () => {
    // 6 + 6 different CVEs: each scanner stored all, the popup shows 8
    const fixes = (scanner: string) =>
      Array.from({ length: 6 }, (_, i) => ({
        cve_id: `CVE-${scanner}-${i}`,
        severity: "HIGH",
        package_name: "pkg",
        installed_version: "1.0",
        fixed_version: "1.1",
      }));
    data({
      LATEST: ["trivy", "grype"].map((scanner) => ({
        ...scan("python", "docker", scanner),
        cve_fixable: 6,
        top_fixable: fixes(scanner),
      })),
    });
    render(App);

    // Keyboard: focus on the row opens the popup, Tab reaches its link
    (await screen.findByRole("link", { name: "docker" })).focus();
    const popup = await screen.findByRole("tooltip");
    await userEvent.tab();
    await userEvent.tab();
    const all = within(popup).getByRole("link", { name: /show all/ });
    expect(all).toHaveFocus();
    await new Promise((resolve) => setTimeout(resolve, 400));
    expect(screen.getByRole("tooltip")).toBeInTheDocument();
  });

  it("compares the CVEs of the scanners of an image on request", async () => {
    location.hash = "#/scanners/python";
    data({
      LATEST: [
        scan("python", "docker", "trivy"),
        scan("python", "docker", "grype"),
      ],
      "CVES#python#docker#trivy": [cve("CVE-1", "LOW"), cve("CVE-2", "LOW")],
      "CVES#python#docker#grype": [cve("CVE-1", "HIGH")],
    });
    render(App);

    const button = await screen.findByRole("button", { name: "Compare CVEs" });
    // Column descriptions on the titles
    const title = screen.getByRole("button", {
      name: /reported by every scanner/,
    });
    // At the window top (happy-dom: 0) below the title, inside the window
    await userEvent.hover(title);
    expect(title.style.getPropertyValue("--top")).toBe("6px");
    expect(title.style.getPropertyValue("--bottom")).toBe("auto");
    expect(title.style.getPropertyValue("--right")).toBe(
      `${innerWidth - 240 - 8}px`,
    );
    expect(load.mock.calls.map(([pk]) => pk)).not.toContain(
      "CVES#python#docker#trivy",
    );
    await userEvent.click(button);

    // grype, trivy totals, then found by all, only grype, only trivy, differs
    const [table] = screen.getAllByRole("table");
    await waitFor(() =>
      expect(rows(table, 3, 4)).toEqual([["1", "0", "1", "1"]]),
    );
    // The numbers link to the filtered CVEs of the image
    expect(
      within(table)
        .getAllByRole("link")
        .map((link) => link.getAttribute("href")),
    ).toEqual([
      "#/image/python/docker",
      "#/image/python/docker?found=grype",
      "#/image/python/docker?found=trivy",
      "#/image/python/docker?found=all",
      "#/image/python/docker?found=only-grype",
      "#/image/python/docker?found=only-trivy",
    ]);
    // In a new tab, named for screen readers
    expect(within(table).getAllByRole("link")[3]).toHaveAttribute(
      "target",
      "_blank",
    );
    expect(
      within(table).getByRole("link", {
        name: "1 CVEs found only by Trivy in docker, opens in a new tab",
      }),
    ).toBeInTheDocument();
  });

  it("filters the CVEs of an image by the scanners from the link", async () => {
    location.hash = "#/image/python/docker?found=only-trivy";
    const scroll = vi.spyOn(Element.prototype, "scrollIntoView");
    data({
      LATEST: [
        scan("python", "docker", "trivy"),
        scan("python", "docker", "grype"),
      ],
      "CVES#python#docker#trivy": [
        cve("CVE-1", "LOW"),
        { ...cve("CVE-2", "LOW"), fixed_version: "" },
      ],
      "CVES#python#docker#grype": [cve("CVE-1", "HIGH")],
    });
    render(App);

    // Only Trivy found CVE-2, shown although it has no fix
    expect(await screen.findByText("CVE-2")).toBeInTheDocument();
    expect(screen.queryByText("CVE-1")).not.toBeInTheDocument();
    // Scrolled to the CVEs
    await waitFor(() =>
      expect(scroll.mock.contexts[0]).toHaveTextContent(/^Vulnerabilities/),
    );
    await userEvent.click(
      screen.getByRole("button", { name: "Found by all 1" }),
    );
    expect(screen.getByText("CVE-1")).toBeInTheDocument();
    expect(screen.queryByText("CVE-2")).not.toBeInTheDocument();
    // All CVEs of one scanner
    await userEvent.click(screen.getByRole("button", { name: "By Trivy 2" }));
    expect(screen.getByText("CVE-1")).toBeInTheDocument();
    expect(screen.getByText("CVE-2")).toBeInTheDocument();
    scroll.mockRestore();
  });

  it("does not scroll when the reader scrolled while the CVEs loaded", async () => {
    location.hash = "#/image/python/docker?found=all";
    const scroll = vi.spyOn(Element.prototype, "scrollIntoView");
    vi.spyOn(window, "scrollY", "get").mockReturnValue(100);
    data({
      LATEST: [scan("python", "docker", "trivy")],
      "CVES#python#docker#trivy": [cve("CVE-1", "LOW")],
    });
    render(App);

    expect(await screen.findByText("CVE-1")).toBeInTheDocument();
    await new Promise((resolve) => requestAnimationFrame(resolve));
    await new Promise((resolve) => requestAnimationFrame(resolve));
    expect(scroll).not.toHaveBeenCalled();
    vi.restoreAllMocks();
  });

  it("shows all CVEs for an unknown filter in the link", async () => {
    location.hash = "#/image/python/docker?found=Trivy";
    data({
      LATEST: [
        scan("python", "docker", "trivy"),
        scan("python", "docker", "grype"),
      ],
      "CVES#python#docker#trivy": [cve("CVE-1", "LOW")],
    });
    render(App);

    expect(await screen.findByText("CVE-1")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Any scanner 1" }),
    ).toHaveAttribute("aria-pressed", "true");
  });

  it("compares the CVEs of all images on request", async () => {
    location.hash = "#/scanners/python";
    data({
      LATEST: [
        scan("python", "docker", "trivy"),
        scan("python", "docker", "grype"),
        scan("python", "x", "trivy"),
        scan("python", "x", "grype"),
      ],
      "CVES#python#docker#trivy": [cve("CVE-1", "LOW")],
      "CVES#python#docker#grype": [cve("CVE-1", "LOW")],
      "CVES#python#x#trivy": [cve("CVE-2", "LOW")],
      "CVES#python#x#grype": [],
    });
    render(App);

    await userEvent.click(
      await screen.findByRole("button", { name: "Compare all" }),
    );

    const [table] = screen.getAllByRole("table");
    await waitFor(() =>
      expect(rows(table, 3, 4)).toEqual([
        ["1", "0", "0", "0"],
        ["0", "0", "1", "0"],
      ]),
    );
    expect(
      screen.queryByRole("button", { name: /Compare/ }),
    ).not.toBeInTheDocument();
  });

  it("shows the CVEs with a fix first, all when none has a fix", async () => {
    location.hash = "#/image/python/docker";
    data({
      LATEST: [scan("python", "docker", "trivy"), scan("python", "x", "trivy")],
      "CVES#python#docker#trivy": [
        cve("CVE-FIX", "LOW"),
        { ...cve("CVE-NOFIX", "CRITICAL"), fixed_version: "" },
      ],
      "CVES#python#x#trivy": [
        { ...cve("CVE-NOFIX", "CRITICAL"), fixed_version: "" },
      ],
    });
    render(App);

    expect(await screen.findByText("CVE-FIX")).toBeInTheDocument();
    expect(screen.queryByText("CVE-NOFIX")).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /^All 2/ }));
    expect(screen.getByText("CVE-NOFIX")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("link", { name: "x" }));
    expect(await screen.findByText("CVE-NOFIX")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^All 1/ })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
  });

  it("lists only the days with scans", async () => {
    location.hash = "#/raw/2026-11-20";
    data({
      LATEST: [scan("python", "docker", "trivy")],
      DAYS: [{ sk: "2026-11-18" }, { sk: "2026-11-20" }],
    });
    render(App);

    const days = await screen.findByRole("combobox", { name: "Day" });
    expect(
      within(days)
        .getAllByRole("option")
        .map((option) => option.getAttribute("value")),
    ).toEqual(["2026-11-20", "2026-11-18"]);
    expect(screen.getByRole("link", { name: "Previous day" })).toHaveAttribute(
      "href",
      "#/raw/2026-11-18",
    );
  });

  it("shows the raw items of one day", async () => {
    location.hash = "#/raw/2026-11-20";
    data({ LATEST: [scan("python", "docker", "trivy")] });
    render(App);

    await userEvent.click(await screen.findByText("python / docker / Trivy"));
    expect(screen.getByText('"CVES#python#docker#trivy"')).toBeInTheDocument();
    expect(load).toHaveBeenCalledWith("HISTORY#python", [
      "2026-11-20",
      "2026-11-20~",
    ]);
  });
});
