import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { query } from "./dynamodb";

// Fake DynamoDB client - no AWS or Cognito calls
const send = vi.hoisted(() => vi.fn());
vi.mock("@aws-sdk/client-dynamodb", () => ({ DynamoDBClient: class {} }));
vi.mock("@aws-sdk/credential-providers", () => ({
  fromCognitoIdentityPool: () => undefined,
}));
vi.mock("@aws-sdk/lib-dynamodb", () => ({
  DynamoDBDocumentClient: { from: () => ({ send }) },
  QueryCommand: class {
    input: unknown;
    constructor(input: unknown) {
      this.input = input;
    }
  },
}));

describe("query", () => {
  beforeEach(() => {
    send.mockReset();
  });

  it("reads all pages of a partition", async () => {
    send
      .mockResolvedValueOnce({
        Items: [{ sk: "1" }, { sk: "2" }],
        LastEvaluatedKey: { pk: "LATEST", sk: "2" },
      })
      .mockResolvedValueOnce({ Items: [{ sk: "3" }] });

    expect(await query("LATEST")).toEqual([
      { sk: "1" },
      { sk: "2" },
      { sk: "3" },
    ]);
    expect(send).toHaveBeenCalledTimes(2);
    expect(send.mock.calls[0][0].input).toEqual({
      TableName: "container-image-scans",
      KeyConditionExpression: "pk = :pk",
      ExpressionAttributeValues: { ":pk": "LATEST" },
      ExclusiveStartKey: undefined,
    });
    expect(send.mock.calls[1][0].input.ExclusiveStartKey).toEqual({
      pk: "LATEST",
      sk: "2",
    });
  });

  it("returns an empty list for an empty partition", async () => {
    send.mockResolvedValueOnce({});

    expect(await query("CVES#none")).toEqual([]);
  });

  it("reads only the sort keys of a range", async () => {
    send.mockResolvedValueOnce({ Items: [] });

    await query("HISTORY#python", ["2026-11-01", "~"]);

    expect(send.mock.calls[0][0].input).toMatchObject({
      KeyConditionExpression: "pk = :pk AND sk BETWEEN :from AND :to",
      ExpressionAttributeValues: {
        ":pk": "HISTORY#python",
        ":from": "2026-11-01",
        ":to": "~",
      },
    });
  });
});

describe("load", () => {
  // Fake DynamoDB partitions, finished_at of the newest DAYS item, failing pks
  let partitions: Record<string, unknown[]>;
  let finishedAt: string | undefined;
  // The DAYS query answers when it resolves
  let days: Promise<void>;
  let failing: Set<string>;
  // Fake Cache Storage: cache name -> URL -> body
  let stores: Map<string, Map<string, string>>;
  let load: typeof import("./dynamodb").load;

  const CVES = "container-image-scans-cves";
  const DAILY = "container-image-scans-2026-01-01T05:00:00Z";

  // A new page view: new module (no memoized data), same browser cache
  async function reload() {
    vi.resetModules();
    ({ load } = await import("./dynamodb"));
    send.mockClear();
  }

  // Partitions queried since the last reload(), without the DAYS check
  const queried = () =>
    send.mock.calls
      .map(([command]) => command.input.ExpressionAttributeValues[":pk"])
      .filter((pk) => pk !== "DAYS");

  beforeEach(async () => {
    partitions = { LATEST: [{ sk: "a" }], "CVES#x": [{ sk: "1" }] };
    finishedAt = "2026-01-01T05:00:00Z";
    days = Promise.resolve();
    failing = new Set();
    send.mockReset();
    send.mockImplementation(async ({ input }) => {
      const pk = input.ExpressionAttributeValues[":pk"];
      if (input.Limit === 1) {
        await days;
        return { Items: [{ sk: "2026-01-01", finished_at: finishedAt }] };
      }
      if (failing.delete(pk)) {
        throw new Error("ThrottlingException");
      }
      return { Items: partitions[pk] ?? [] };
    });
    stores = new Map();
    vi.stubGlobal("caches", {
      open: async (name: string) => {
        const store = stores.get(name) ?? new Map<string, string>();
        stores.set(name, store);
        return {
          match: async (url: string) =>
            store.has(url) ? new Response(store.get(url)) : undefined,
          put: async (url: string, response: Response) => {
            store.set(url, await response.text());
          },
          keys: async () => [...store.keys()],
        };
      },
      keys: async () => [...stores.keys()],
      delete: async (name: string) => stores.delete(name),
      match: async (url: string) => {
        const store = [...stores.values()].find((s) => s.has(url));
        return store && new Response(store.get(url));
      },
    });
    await reload();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("queries a partition once, but again after an error", async () => {
    failing.add("LATEST");

    await expect(load("LATEST")).rejects.toThrow("ThrottlingException");
    expect(await load("LATEST")).toEqual([{ sk: "a" }]);
    expect(await load("LATEST")).toEqual([{ sk: "a" }]);
    expect(queried()).toEqual(["LATEST", "LATEST"]);
  });

  it("does not wait for the DAYS check when nothing is cached", async () => {
    let answer = () => {};
    days = new Promise((resolve) => (answer = resolve));

    const items = load("LATEST");
    await vi.waitFor(() => expect(queried()).toEqual(["LATEST"]));
    answer();

    expect(await items).toEqual([{ sk: "a" }]);
    // Cached with the run, the next page view reads nothing
    await reload();
    await load("LATEST");
    expect(queried()).toEqual([]);
  });

  it("keeps nothing when the run finished just before a slow check", async () => {
    const now = Date.now();
    finishedAt = new Date(now - 30_000).toISOString();
    let answer = () => {};
    days = new Promise((resolve) => (answer = resolve));
    const clock = vi.spyOn(Date, "now").mockReturnValue(now);

    const items = load("LATEST");
    await vi.waitFor(() => expect(queried()).toEqual(["LATEST"]));
    // The DAYS answer comes 2 minutes later (throttled, suspended tab)
    clock.mockReturnValue(now + 120_000);
    answer();
    await items;

    expect(stores.size).toBe(0);
  });

  it("keeps the data until the next finished upload run", async () => {
    await load("LATEST");
    await reload();

    expect(await load("LATEST")).toEqual([{ sk: "a" }]);
    expect(queried()).toEqual([]);

    finishedAt = "2026-01-02T05:00:00Z";
    partitions.LATEST = [{ sk: "b" }];
    await reload();

    expect(await load("LATEST")).toEqual([{ sk: "b" }]);
    expect([...stores.keys()]).toEqual([
      "container-image-scans-2026-01-02T05:00:00Z",
    ]);
  });

  it.each([
    ["during an upload run", undefined],
    ["right after it", new Date().toISOString()],
  ])("keeps nothing but CVES %s", async (_, at) => {
    finishedAt = at;
    await load("LATEST");
    await reload();
    await load("LATEST");

    expect(queried()).toEqual(["LATEST"]);
    expect(stores.size).toBe(0);
  });

  it("keeps complete CVES partitions across upload runs", async () => {
    partitions["CVES#y"] = [{ sk: "1" }];
    await load("CVES#x", undefined, 1);
    // Eventually consistent read: one item still missing
    await load("CVES#y", undefined, 2);
    finishedAt = "2026-01-02T05:00:00Z";
    await reload();

    await load("CVES#x", undefined, 1);
    await load("CVES#y", undefined, 2);

    expect(queried()).toEqual(["CVES#y"]);
    expect(stores.get(CVES)?.size).toBe(1);
  });

  it("queries again when the stored CVES are not complete", async () => {
    await load("CVES#x", undefined, 1);
    const [url] = stores.get(CVES)!.keys();
    stores.get(CVES)!.set(url, "{}");
    await reload();

    expect(await load("CVES#x", undefined, 1)).toEqual([{ sk: "1" }]);
    await reload();
    // Stored with 1 item, the scan has 2
    await load("CVES#x", undefined, 2);

    expect(queried()).toEqual(["CVES#x"]);
  });

  it("keeps a CVES range with the daily data", async () => {
    await load("CVES#x", ["a", "b"], 1);

    expect([...stores.keys()]).toEqual([DAILY]);
  });

  it("drops the CVES partitions above 200", async () => {
    const urls = Array.from({ length: 200 }, (_, i) => [`${i}`, "[]"]);
    stores.set(CVES, new Map(urls as [string, string][]));

    await load("CVES#x", undefined, 1);

    expect(stores.has(CVES)).toBe(false);
  });

  it("works without Cache Storage", async () => {
    vi.stubGlobal("caches", undefined);
    await reload();

    expect(await load("LATEST")).toEqual([{ sk: "a" }]);
    expect(await load("CVES#x", undefined, 1)).toEqual([{ sk: "1" }]);
  });

  it("removes the localStorage cache of the first version", async () => {
    localStorage.setItem("container-image-scans:CVES#x", "[]");
    localStorage.setItem("other", "kept");
    await reload();

    expect(Object.keys(localStorage)).toEqual(["other"]);
  });
});
