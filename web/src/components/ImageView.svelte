<script lang="ts">
  import { untrack } from "svelte";
  import HeaderTip from "./HeaderTip.svelte";
  import {
    counts,
    daily,
    day,
    daysAgo,
    daysBetween,
    formatBytes,
    formatDate,
    href,
    mergeCves,
    message,
    overlap,
    pinned,
    severityOf,
    shortDigest,
    withLatest,
    barSeries,
    sameImage,
      scannerName,
    vendorCvesUrl,
  } from "../lib/data";
  import {
    load,
    type Cve,
    type History,
    type Lifecycle,
    type Scan,
  } from "../lib/dynamodb";
  import { loadHistory } from "../lib/history";
  import CveTable from "./CveTable.svelte";
  import DayPicker from "./DayPicker.svelte";
  import GroupChips from "./GroupChips.svelte";
  import ImageLink from "./ImageLink.svelte";
  import SeverityCounts from "./SeverityCounts.svelte";
  import StackedBars from "./StackedBars.svelte";

  let {
    scans,
    group,
    groups,
    vendor,
    day: selectedDay,
    found,
    range,
  }: {
    scans: Scan[];
    group: string;
    groups: string[];
    vendor: string;
    // Shown day (YYYY-MM-DD), default: the latest scans
    day?: string;
    // Initial "Found by" filter of the CVE table
    found?: string;
    range: number;
  } = $props();

  let vendors = $derived([
    ...new Set(scans.filter((s) => s.group === group).map((s) => s.vendor)),
  ]);
  // Latest scan of this image by every scanner
  let imageScans = $derived(
    scans.filter((s) => s.group === group && s.vendor === vendor),
  );
  let description = $derived(imageScans[0].image_description);
  let from = $derived(daysAgo(range));
  // The inputs are parameters: a $derived tracks only what it reads before
  // the first await - the image (group, vendor) comes from latest[0]
  let history = $derived(historyOf(imageScans, from));
  // Scans of the shown day (the last of the day by every scanner) + their CVEs
  let shown = $derived(
    scansOf(imageScans, selectedDay).then((list) => ({
      scans: list,
      details: loadDetails(list),
    })),
  );
  let copied = $state(false);

  // Daily scans of every scanner (oldest first) and the days with scans (newest first)
  async function historyOf(latest: Scan[], since: string) {
    const { group: g, vendor: v } = latest[0];
    const all = (await loadHistory(g, since, latest)).filter(
      (h) => h.vendor === v,
    );
    const perScanner = latest.map((scan) =>
      daily(all.filter((h) => h.scanner === scan.scanner)),
    );
    const days = [
      ...new Set(perScanner.flat().map((h) => day(h.scanned_at))),
    ].sort();
    return { perScanner, days: days.reverse() };
  }

  async function scansOf(latest: Scan[], when?: string): Promise<History[]> {
    if (!when) {
      return latest;
    }
    const { group: g, vendor: v } = latest[0];
    const items = await load<History>(`HISTORY#${g}`, [when, `${when}~`]);
    const all = withLatest(items, latest, when).filter(
      (h) => h.vendor === v && day(h.scanned_at) === when,
    );
    return latest
      .map((scan) => daily(all.filter((h) => h.scanner === scan.scanner)).pop())
      .filter((h): h is History => h !== undefined);
  }

  async function loadDetails(list: History[]) {
    const at = list.reduce(
      (latest, s) => (s.scanned_at > latest ? s.scanned_at : latest),
      "",
    );
    const [cves, lifecycles] = await Promise.all([
      Promise.all(
        list.map((s) => load<Cve>(s.cves_pk, undefined, s.cve_total)),
      ),
      Promise.all(
        list.map((s) =>
          load<Lifecycle>(`LIFECYCLE#${s.group}#${s.vendor}#${s.scanner}`),
        ),
      ),
    ]);
    const byScanner = <T,>(values: T[]) =>
      Object.fromEntries(list.map((s, i) => [s.scanner, values[i]]));
    const rows = mergeCves(byScanner(cves), byScanner(lifecycles), at);
    const removed = list
      .flatMap((s, i) =>
        lifecycles[i]
          .filter((item) => item.removed_at === s.scanned_at)
          .map((item) => ({ ...item, scanner: s.scanner })),
      )
      .sort((a, b) => a.sk.localeCompare(b.sk));
    return {
      at,
      rows,
      removed,
      overlap: overlap(
        rows,
        list.map((s) => s.scanner),
      ),
    };
  }

  async function copy(text: string) {
    await navigator.clipboard.writeText(text);
    copied = true;
    setTimeout(() => (copied = false), 1500);
  }

  const showDay = (value: string) =>
    (location.hash = href("image", group, vendor, value));

  // A link with a "Found by" filter opens the CVEs - once the chart above
  // them is drawn (it moves them down), not again on a range change, and
  // not when the reader already scrolled while the CVEs loaded
  function scrollTo(node: HTMLElement) {
    if (untrack(() => found)) {
      const scroll = () =>
        requestAnimationFrame(
          () => scrollY === 0 && node.scrollIntoView({ block: "start" }),
        );
      untrack(() => history).then(scroll, scroll);
    }
  }
</script>

<section class="stack">
  <div class="pickers">
    <GroupChips {groups} {group} tab="image" />
    <nav class="chips" aria-label="Images of {group}">
      {#each vendors as name (name)}
        <a
          class="chip"
          href={href("image", group, name, selectedDay)}
          aria-current={name === vendor ? "page" : undefined}>{name}</a
        >
      {/each}
    </nav>
  </div>

  {#await history then { days }}
    {#if days.length}
      <div class="days">
        <span class="muted">Scan of</span>
        <DayPicker
          {days}
          selected={selectedDay ?? days[0]}
          link={(value) => href("image", group, vendor, value)}
        />
        {#if selectedDay}
          <a class="chip" href={href("image", group, vendor)}>Latest</a>
        {/if}
      </div>
    {/if}
  {:catch error}
    <p class="error">Error: {message(error)}</p>
  {/await}

  {#await shown}
    <p class="status" role="status">Loading ...</p>
  {:then { scans: list, details }}
    {#if !list.length}
      <p class="muted" role="status">
        No scan of this image on {formatDate(selectedDay)}.
      </p>
    {:else}
      {@const current = list[0]}
      {@const ref = pinned(current.image, current.image_digest)}
      {@const cvesUrl = vendorCvesUrl(current)}
      {@const build = current.image_platform_digest}
      <article class="card head">
        <div>
          <p class="muted crumbs">
            <a href={href("compare", group)}>{group}</a> / {vendor}
          </p>
          <h1 class="mono"><ImageLink image={current.image} /></h1>
          <p class="muted">{description}</p>
          <div class="pull">
            <code>docker pull {ref}</code>
            <button type="button" class="chip" onclick={() => copy(`docker pull ${ref}`)}
              >{copied ? "Copied" : "Copy"}</button
            >
            {#if cvesUrl}
              <a
                class="chip"
                href={cvesUrl}
                target="_blank"
                rel="noopener noreferrer"
                title={cvesUrl.includes("sha256-")
                  ? "CVEs of the scanned image on the vendor's site"
                  : "CVEs on the vendor's site - of their latest image, not always the scanned tag"}
                >Vendor CVEs</a
              >
            {/if}
          </div>
          {#if current.image_platform && build}
            <p
              class="muted scanned"
              title="Other platforms can have other packages and CVEs"
            >
              Scanned: the <strong>{current.image_platform}</strong> build
              <code title={build}>{shortDigest(build)}</code> of this image -
              <code>docker pull --platform {current.image_platform} {ref}</code>
              gets exactly it.
            </p>
          {/if}
        </div>
        <dl class="meta">
          <dt>
            <HeaderTip
              label="Digest"
              text="Of the image index: the builds of all platforms, docker pull picks the one of your computer"
            />
          </dt>
          <dd class="mono" title={current.image_digest}>
            {shortDigest(current.image_digest)}
          </dd>
          <dt>Size</dt>
          <dd>
            {current.image_size === undefined
              ? "not recorded yet"
              : formatBytes(current.image_size)}
          </dd>
          <dt>Created</dt>
          <dd>
            {current.image_created === undefined
              ? "not recorded yet"
              : formatDate(current.image_created)}
          </dd>
          <dt>Scanned</dt>
          <dd>{formatDate(current.scanned_at)}</dd>
          {#each list as scan (scan.sk)}
            <dt>{scannerName(scan.scanner)}</dt>
            <dd>
              v{scan.scanner_version}, DB {formatDate(scan.scanner_db)}
            </dd>
          {/each}
        </dl>
      </article>

      {#if !sameImage(list)}
        <p class="card warning" role="status">
          The scanners scanned different versions of the image (a scan
          failed after the tag moved) - their CVEs are shown together:
          {list
            .map(
              (scan) =>
                `${scannerName(scan.scanner)} ${shortDigest(scan.image_digest)} (${formatDate(scan.scanned_at)})`,
            )
            .join(", ")}
        </p>
      {/if}

      <div class="grid scanners">
        {#each list as scan (scan.sk)}
          <article class="card">
            <div class="card-head">
              <h2>{scannerName(scan.scanner)}</h2>
              <span class="total">{scan.cve_total}</span>
            </div>
            <SeverityCounts counts={counts(scan)} bar />
            {#if scan.cve_fixable !== undefined}
              <p class="muted small">
                {scan.cve_fixable} with a fix available
              </p>
            {/if}
          </article>
        {/each}
      </div>

      {#await history then { perScanner }}
        <article class="card">
          <div class="card-head">
            <h2>CVEs over time</h2>
            <span class="muted">last {range} days - click a day</span>
          </div>
          <StackedBars
            title="{vendor} CVEs by severity"
            height={280}
            selected={day(list[0].scanned_at)}
            onselect={showDay}
            series={barSeries(imageScans, perScanner)}
          />
        </article>
      {:catch error}
        <p class="error">Error: {message(error)}</p>
      {/await}

      {#await details}
        <p class="status" role="status">Loading CVEs ...</p>
      {:then data}
    <article class="card cves" {@attach scrollTo}>
      <div class="card-head">
        <h2>Vulnerabilities</h2>
        <span class="muted">
          {[
            `${data.overlap.all} found by all scanners`,
            ...Object.entries(data.overlap.only).map(
              ([name, count]) => `${count} only by ${scannerName(name)}`,
            ),
            `${data.overlap.severityDiffers} with different severities`,
          ].join(" · ")} ·
          <a href={href("scanners", group)}>compare scanners</a>
        </span>
      </div>
      <CveTable
        rows={data.rows}
        scanners={list.map((s) => s.scanner)}
        latest={data.at}
        {found}
      />
    </article>

    <article class="card">
      <div class="card-head">
        <h2>Removed since previous scan</h2>
        <span class="muted">CVEs which were in the previous scan and are gone in this one</span>
      </div>
      {#if data.removed.length}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>CVE</th>
                <th>Severity</th>
                <th>Package</th>
                <th>
                  <HeaderTip
                    label="Scanner"
                    text="Scanner which reported the CVE"
                  />
                </th>
                <th>
                  <HeaderTip
                    label="First detected"
                    text="First scan which found the CVE in this image"
                  />
                </th>
                <th>
                  <HeaderTip
                    label="Fix available"
                    text="First scan which reported a fixed package version"
                  />
                </th>
                <th class="num">
                  <HeaderTip
                    label="Days in image"
                    text="Days from first detected to removed"
                  />
                </th>
                <th class="num">
                  <HeaderTip
                    label="Days from fix"
                    text="Days from the available fix to removed"
                  />
                </th>
              </tr>
            </thead>
            <tbody>
              {#each data.removed as item (`${item.scanner}#${item.sk}`)}
                <tr>
                  <td class="mono">{item.cve_id}</td>
                  <td
                    ><span class="badge sev-{severityOf(item.severity)}"
                      >{severityOf(item.severity)}</span
                    ></td
                  >
                  <td>{item.package_name}</td>
                  <td>{scannerName(item.scanner)}</td>
                  <td>{formatDate(item.first_seen)}</td>
                  <td>{formatDate(item.fix_seen)}</td>
                  <td class="num"
                    >{daysBetween(item.first_seen, item.removed_at!)}</td
                  >
                  <td class="num"
                    >{item.fix_seen
                      ? daysBetween(item.fix_seen, item.removed_at!)
                      : "-"}</td
                  >
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else}
        <p class="muted">
          No CVE was removed since the previous scan.
        </p>
      {/if}
    </article>
      {:catch error}
        <p class="error" role="status">Error: {message(error)}</p>
      {/await}
    {/if}
  {:catch error}
    <p class="error" role="status">Error: {message(error)}</p>
  {/await}
</section>

<style>
  .pickers {
    display: grid;
    gap: 0.5rem;
  }

  .days {
    display: flex;
    gap: 0.5rem;
    align-items: center;
    flex-wrap: wrap;
  }


  .head {
    display: flex;
    justify-content: space-between;
    gap: 2rem;
    flex-wrap: wrap;
  }

  .crumbs {
    margin: 0;
  }

  h1 {
    font-size: 1.35rem;
    word-break: break-all;
  }

  .head p {
    margin: 0.25rem 0;
  }

  .pull {
    display: flex;
    gap: 0.5rem;
    align-items: center;
    margin-top: 0.75rem;
  }

  .pull code {
    background: #0a0d13;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.3rem 0.7rem;
  }

  .scanned {
    margin: 0.5rem 0 0;
    font-size: 0.85rem;
  }

  .meta {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 0.2rem 1.25rem;
    margin: 0;
    align-content: start;
  }

  .meta dt {
    color: var(--muted);
  }

  .meta dd {
    margin: 0;
  }

  /* Below the sticky header when scrolled to */
  .cves {
    scroll-margin-top: 4.5rem;
  }

  .warning {
    margin: 0;
    border-color: var(--medium);
    color: var(--medium);
  }

  .scanners {
    grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  }

  .total {
    font-size: 1.5rem;
    font-weight: 600;
  }

  .small {
    font-size: 0.8rem;
    margin: 0.5rem 0 0;
  }

  .badge {
    text-transform: capitalize;
  }
</style>
