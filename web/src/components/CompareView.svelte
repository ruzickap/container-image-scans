<script lang="ts">
  import HeaderTip from "./HeaderTip.svelte";
  import {
    byImage,
    color,
    counts,
    daily,
    day,
    daysAgo,
    fixStats,
    formatBytes,
    formatDate,
    href,
    message,
    shortDigest,
    withLatest,
    barSeries,
      scannerName,
  } from "../lib/data";
  import {
    load,
    type History,
    type Lifecycle,
    type Scan,
  } from "../lib/dynamodb";
  import { loadHistory } from "../lib/history";
  import DayPicker from "./DayPicker.svelte";
  import GroupChips from "./GroupChips.svelte";
  import ImageLink from "./ImageLink.svelte";
  import LineChart from "./LineChart.svelte";
  import SeverityCounts from "./SeverityCounts.svelte";
  import StackedBars from "./StackedBars.svelte";

  let {
    scans,
    group,
    groups,
    day: selectedDay,
    range,
  }: {
    scans: Scan[];
    group: string;
    groups: string[];
    // Day of the scan table (YYYY-MM-DD), default: the latest scans
    day?: string;
    range: number;
  } = $props();

  // Line style of every scanner: solid, dashed, dotted, dash-dot
  const DASHES = [undefined, "6 4", "2 3", "8 3 2 3"];

  let groupScans = $derived(scans.filter((s) => s.group === group));
  // Images of the group with the latest scan of every scanner, fewest CVEs first
  let images = $derived(byImage(groupScans));
  let scanners = $derived([...new Set(scans.map((s) => s.scanner))].sort());
  // Table rows: every scan, the first of an image gets the image cell (rowspan)
  const toRows = <T extends History>(list: { vendor: string; scans: T[] }[]) =>
    list.flatMap((image) =>
      image.scans.map((scan, j) => ({
        scan,
        // Color of the image, the same as in the charts
        index: images.findIndex((i) => i.vendor === image.vendor),
        span: j ? 0 : image.scans.length,
      })),
    );
  let rows = $derived(toRows(images));
  let from = $derived(daysAgo(range));
  let history = $derived(
    loadHistory(group, from, groupScans),
  );
  // Scans of the picked day: from the loaded range, an older day by one query
  let dayHistory = $derived(
    selectedDay && selectedDay < from
      ? load<History>(`HISTORY#${group}`, [selectedDay, `${selectedDay}~`]).then(
          (items) => withLatest(items, groupScans, selectedDay),
        )
      : history,
  );
  let lifecycles = $derived(
    Promise.all(
      groupScans.map((s) => load<Lifecycle>(`LIFECYCLE#${s.sk}`)),
    ).then((lists) => new Map(groupScans.map((s, i) => [s.sk, lists[i]]))),
  );

  // Daily scans of one image by one scanner
  const days = (items: History[], scan: History) =>
    daily(
      items.filter(
        (h) => h.vendor === scan.vendor && h.scanner === scan.scanner,
      ),
    );
  // Last scan of the day of every image and scanner
  const scansOn = (items: History[], when: string) =>
    toRows(
      byImage(
        groupScans
          .map((scan) =>
            days(items, scan).find((h) => day(h.scanned_at) === when),
          )
          .filter((h): h is History => h !== undefined),
      ),
    );
  const fmt = (days?: number) => (days === undefined ? "-" : `${days} d`);
  const showDay = (value: string) =>
    (location.hash = href("compare", group, value));
</script>

<section class="stack">
  <div class="page-head">
    <div>
      <h1>{group}</h1>
      <p class="muted">
        {groupScans[0]?.group_description} - compare the images by {scanners.map(scannerName).join(
          " and ",
        )} over the last {range} days
      </p>
    </div>
    <GroupChips {groups} {group} tab="compare" />
  </div>

  {#await history}
    <p class="status" role="status">Loading history ...</p>
  {:then items}
    {@const max = Math.max(
      1,
      ...groupScans.flatMap((scan) => days(items, scan).map((d) => d.cve_total)),
    )}
    <article class="card">
      <div class="card-head">
        <h2>Total CVEs per image</h2>
        <span class="muted">
          {#each scanners as scanner, i (scanner)}
            {i ? " · " : ""}{["solid", "dashed", "dotted", "dash-dot"][i]} = {scannerName(scanner)}
          {/each}
        </span>
      </div>
      <LineChart
        height={340}
        title="Total CVEs per image"
        series={images.flatMap((image, i) =>
          image.scans.map((scan) => ({
            name: `${image.vendor} · ${scannerName(scan.scanner)}`,
            color: color(i),
            dash: DASHES[scanners.indexOf(scan.scanner)],
            points: days(items, scan).map((d) => ({
              x: day(d.scanned_at),
              y: d.cve_total,
            })),
          })),
        )}
      />
    </article>

    {@const scanDays = [
      ...new Set(
        groupScans.flatMap((scan) =>
          days(items, scan).map((h) => day(h.scanned_at)),
        ),
      ),
    ]
      .sort()
      .reverse()}
    {#await dayHistory}
      <p class="status" role="status">Loading scans ...</p>
    {:then dayItems}
    {@const tableRows = selectedDay ? scansOn(dayItems, selectedDay) : rows}
    <!-- A loaded day older than the range is a picker option too -->
    {@const pickerDays =
      selectedDay && tableRows.length && !scanDays.includes(selectedDay)
        ? [...scanDays, selectedDay].sort().reverse()
        : scanDays}
    <article class="card">
      <div class="card-head">
        <h2>
          {selectedDay ? "Scan of" : "Latest scan"}
          <span class="muted small"
            >{formatDate(
              tableRows.reduce(
                (at, row) => (row.scan.scanned_at > at ? row.scan.scanned_at : at),
                "",
              ) || selectedDay,
            )}</span
          >
        </h2>
        {#if pickerDays.length}
          <div class="days">
            <DayPicker
              days={pickerDays}
              selected={selectedDay ?? pickerDays[0]}
              link={(value) => href("compare", group, value)}
            />
            {#if selectedDay}
              <a class="chip" href={href("compare", group)}>Latest</a>
            {/if}
          </div>
        {/if}
        {#if !selectedDay}
          <span class="muted">Δ = change of the total in {range} days</span>
        {/if}
      </div>
      {#if !tableRows.length}
        <p class="muted" role="status">
          No scans on {formatDate(selectedDay)}.
        </p>
      {:else}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Image</th>
              <th>Scanner</th>
              <th>
                <HeaderTip
                  label="Severity"
                  text="Latest CVEs of the image by severity: critical, high, medium, low, unknown"
                />
              </th>
              <th class="num">
                <HeaderTip
                  label="Total"
                  text="All CVEs found in the latest scan"
                />
              </th>
              <th class="num">
                <HeaderTip
                  label="Fixable"
                  text="CVEs with a fixed package version available"
                />
              </th>
              {#if !selectedDay}
                <th class="num">
                  <HeaderTip
                    label="Δ"
                    text="Change of the total CVEs since the first scan in the selected range"
                  />
                </th>
              {/if}
            </tr>
          </thead>
          <tbody>
            {#each tableRows as row (row.scan.sk)}
              {@const scan = row.scan}
              {@const list = days(items, scan)}
              {@const delta = list.length ? scan.cve_total - list[0].cve_total : 0}
              <tr class:first={row.span}>
                {@render rowStart(row)}
                  <td><SeverityCounts counts={counts(scan)} /></td>
                  <td class="num"><b>{scan.cve_total}</b></td>
                  <td class="num">{scan.cve_fixable ?? "-"}</td>
                  {#if !selectedDay}
                    <td
                      class="num"
                      class:delta-up={delta > 0}
                      class:delta-down={delta < 0}
                      >{delta > 0 ? "+" : ""}{delta}</td
                    >
                  {/if}
                </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {/if}
    </article>
    {:catch error}
      <p class="error" role="status">Error: {message(error)}</p>
    {/await}

    <div class="grid charts">
      {#each images as image, i (image.vendor)}
        <article class="card">
          <div class="card-head">
            <h3>
              <i class="dot" style:background={color(i)}></i>
              <a href={href("image", group, image.vendor)}>{image.vendor}</a>
            </h3>
            <span class="mono muted"><ImageLink image={image.scans[0].image} /></span>
          </div>
          <StackedBars
            title="{image.vendor} CVEs by severity"
            {max}
            height={260}
            selected={selectedDay ?? scanDays[0]}
            onselect={showDay}
            series={barSeries(
              image.scans,
              image.scans.map((scan) => days(items, scan)),
            )}
          />
        </article>
      {/each}
    </div>
  {:catch error}
    <p class="error" role="status">Error: {message(error)}</p>
  {/await}

  <article class="card">
    <div class="card-head">
      <h2>How fast are CVEs fixed?</h2>
      <span class="muted">Medians since the CVE tracking started</span>
    </div>
    {#await lifecycles}
      <p class="status">Loading CVE lifecycles ...</p>
    {:then all}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Image</th>
              <th>Scanner</th>
              <th class="num">
                <HeaderTip
                  label="CVEs removed"
                  text="CVEs which were in the image and are gone since the CVE tracking started"
                />
              </th>
              <th class="num">
                <HeaderTip
                  label="Days in image"
                  text="Median days a removed CVE was in the image"
                />
              </th>
              <th class="num">
                <HeaderTip
                  label="Days from fix to image"
                  text="Median days from the first fixed package version to an image without the CVE"
                />
              </th>
              <th class="num">
                <HeaderTip
                  label="Open with fix"
                  text="CVEs still in the image although a fixed package version is available"
                />
              </th>
              <th class="num">
                <HeaderTip
                  label="Longest wait"
                  text="Days the oldest open CVE with a fix has been waiting for a new image"
                />
              </th>
            </tr>
          </thead>
          <tbody>
            {#each rows as row (row.scan.sk)}
              {@const stats = fixStats(
                all.get(row.scan.sk) ?? [],
                row.scan.scanned_at,
              )}
              <tr class:first={row.span}>
                {@render rowStart(row)}
                  <td class="num">{stats.removed}</td>
                  <td class="num">{fmt(stats.daysInImage)}</td>
                  <td class="num">{fmt(stats.daysToFix)}</td>
                  <td class="num">{stats.openFixable}</td>
                  <td class="num">{fmt(stats.longestWait)}</td>
                </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <p class="muted note">
        "Fix" = the first scan which reported a fixed version of the package
        (the fix is available upstream / in the distribution). "Days from fix
        to image" = until the vendor shipped an image without the CVE.
      </p>
    {:catch error}
      <p class="error">Error: {message(error)}</p>
    {/await}
  </article>
</section>

<!-- Image cell shared by the scanner rows of one image (rowspan) -->
{#snippet rowStart({
  scan,
  index,
  span,
}: {
  scan: History;
  index: number;
  span: number;
})}
  {#if span}
    <td rowspan={span}>
      <a href={href("image", group, scan.vendor)}>
        <i class="dot" style:background={color(index)}></i>{scan.vendor}</a
      >
      <div class="mono muted"><ImageLink image={scan.image} /></div>
      <div class="muted small">
        {formatBytes(scan.image_size)} · created {formatDate(
          scan.image_created,
        )} ·
        <span class="mono" title={scan.image_digest}
          >{shortDigest(scan.image_digest)}</span
        >
      </div>
    </td>
  {/if}
  <td>{scannerName(scan.scanner)}</td>
{/snippet}

<style>
  .dot {
    display: inline-block;
    width: 0.55rem;
    height: 0.55rem;
    border-radius: 50%;
    margin-right: 0.4rem;
  }

  .card-head .mono {
    font-size: 0.75rem;
  }

  td .mono {
    font-size: 0.75rem;
  }

  .charts {
    grid-template-columns: repeat(auto-fill, minmax(min(100%, 560px), 1fr));
  }

  .small {
    font-size: 0.75rem;
  }

  .days {
    display: flex;
    gap: 0.5rem;
    align-items: center;
  }

  /* Scanner rows of one image share the image cell - a line only between images */
  tbody td {
    border-bottom: 0;
  }

  tbody tr.first td {
    border-top: 1px solid var(--border);
  }

  .note {
    font-size: 0.8rem;
    margin: 0.75rem 0 0;
  }
</style>
