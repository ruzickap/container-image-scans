<script lang="ts">
  // Table column title with its description on hover / focus
  let { label, text }: { label: string; text: string } = $props();

  // Above the title (below near the window top), inside the window - fixed,
  // so a scrolling table does not clip it
  // shortcut: placed once on hover, off while scrolling - recompute on scroll
  // if it annoys
  function place(event: Event) {
    const title = event.currentTarget as HTMLElement;
    const rect = title.getBoundingClientRect();
    // .tip width: min(15rem, 100vw - 1rem), ~6 lines high at most
    const width = Math.min(240, innerWidth - 16);
    const above = rect.top > 200;
    title.style.setProperty(
      "--top",
      above ? "auto" : `${rect.bottom + 6}px`,
    );
    title.style.setProperty(
      "--bottom",
      above ? `${innerHeight - rect.top + 6}px` : "auto",
    );
    title.style.setProperty(
      "--right",
      `${Math.max(8, Math.min(innerWidth - rect.right, innerWidth - width - 8))}px`,
    );
  }
</script>

<button type="button" class="info" onpointerenter={place} onfocus={place}
  >{label}<span class="tip">{text}</span></button
>

<style>
  .info {
    padding: 0;
    border: 0;
    border-bottom: 1px dotted var(--muted);
    background: none;
    color: inherit;
    font: inherit;
    letter-spacing: inherit;
    text-transform: inherit;
    cursor: help;
  }

  .tip {
    display: none;
    position: fixed;
    z-index: 10;
    top: var(--top);
    bottom: var(--bottom);
    right: var(--right);
    width: min(15rem, calc(100vw - 1rem));
    padding: 0.5rem 0.7rem;
    background: var(--popup);
    border: 1px solid var(--accent);
    border-radius: 8px;
    box-shadow: 0 8px 24px rgb(0 0 0 / 60%);
    color: var(--text);
    font-size: 0.8rem;
    font-weight: 400;
    text-align: left;
    text-transform: none;
    letter-spacing: 0;
    white-space: normal;
  }

  .info:hover .tip,
  .info:focus-visible .tip {
    display: block;
  }
</style>
