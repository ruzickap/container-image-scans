// DynamoDB access with Cognito guest credentials - guests can only GetItem / BatchGetItem / Query the table
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { fromCognitoIdentityPool } from "@aws-sdk/credential-providers";
import { DynamoDBDocumentClient, QueryCommand } from "@aws-sdk/lib-dynamodb";

// Public values (outputs of opentofu/aws in ruzickap/my-git-projects)
const REGION = "eu-central-1";
const TABLE = "container-image-scans";
const IDENTITY_POOL_ID = "eu-central-1:52860e4f-1539-4b91-a8aa-a3862fa7cf65";

// "HISTORY#<group>" item - summary of one scan (sk: <scanned_at>#<vendor>#<scanner>)
export interface History {
  sk: string;
  group: string;
  vendor: string;
  image: string;
  scanner: string;
  scanner_version: string;
  scanner_db: string;
  image_digest: string;
  // Missing in scans before the dashboard redesign
  image_size?: number;
  image_created?: string;
  // Docker Hardened Images only (com.docker.dhi.definition label)
  image_definition?: string;
  // The pulled (= scanned) build of a multi-platform image, e.g. linux/arm64
  // ("" when unknown, missing in older scans)
  image_platform?: string;
  image_platform_digest?: string;
  scanned_at: string;
  cves_pk: string;
  cve_total: number;
  cve_critical: number;
  cve_high: number;
  cve_medium: number;
  cve_low: number;
  cve_fixable?: number;
}

// "LATEST" item - latest scan of one image (group + vendor) by one scanner
export interface Scan extends History {
  group_description: string;
  image_description: string;
  // Worst CVEs with a fixed version (missing in scans before the redesign)
  top_fixable?: Omit<Cve, "sk" | "description" | "url">[];
}

// "LIFECYCLE#<group>#<vendor>#<scanner>" item - one CVE + package of an image over time
export interface Lifecycle {
  sk: string;
  cve_id: string;
  package_name: string;
  severity: string;
  installed_version: string;
  fixed_version: string;
  first_seen: string;
  // First scan with a fixed version / first scan without the CVE
  fix_seen?: string;
  removed_at?: string;
}

// One CVE of one package found by one scan
export interface Cve {
  sk: string;
  cve_id: string;
  severity: string;
  description: string;
  url: string;
  package_name: string;
  installed_version: string;
  fixed_version: string;
}

const db = DynamoDBDocumentClient.from(
  new DynamoDBClient({
    region: REGION,
    // Local development only: e.g. VITE_DYNAMODB_ENDPOINT=http://localhost:8000 for DynamoDB Local
    endpoint: import.meta.env.VITE_DYNAMODB_ENDPOINT || undefined,
    credentials: fromCognitoIdentityPool({
      identityPoolId: IDENTITY_POOL_ID,
      clientConfig: { region: REGION },
    }),
  }),
);

// All items of one partition (optionally only sk between skRange) - Query returns max. 1 MB per page
export async function query<T>(
  pk: string,
  skRange?: [string, string],
): Promise<T[]> {
  const items: T[] = [];
  let startKey: Record<string, unknown> | undefined;
  do {
    const page = await db.send(
      new QueryCommand({
        TableName: TABLE,
        KeyConditionExpression: skRange
          ? "pk = :pk AND sk BETWEEN :from AND :to"
          : "pk = :pk",
        ExpressionAttributeValues: skRange
          ? { ":pk": pk, ":from": skRange[0], ":to": skRange[1] }
          : { ":pk": pk },
        ExclusiveStartKey: startKey,
      }),
    );
    items.push(...((page.Items ?? []) as T[]));
    startKey = page.LastEvaluatedKey;
  } while (startKey);
  return items;
}

// Browser Cache Storage: "<PREFIX>cves" keeps the CVES partitions (they
// never change), "<PREFIX><finished_at>" the rest until the next upload run
const PREFIX = "container-image-scans-";
const CVES = `${PREFIX}cves`;
// shortcut: all stored CVES partitions are dropped above this count (~16 MB),
// keep the recently used ones if visitors read more than that
const CVES_MAX = 200;

// finished_at of the newest finished upload run (DAYS item), memoized.
// Undefined during a run or within a minute after it (eventually consistent
// reads may still return older items) - then nothing but CVES is stored.
let finished: Promise<string | undefined> | undefined;

function finishedRun(): Promise<string | undefined> {
  // Reads start after this - the minute counts from here, not from the answer
  const started = Date.now();
  finished ??= db
    .send(
      new QueryCommand({
        TableName: TABLE,
        KeyConditionExpression: "pk = :pk",
        ExpressionAttributeValues: { ":pk": "DAYS" },
        ScanIndexForward: false,
        Limit: 1,
      }),
    )
    .then(async (page) => {
      const at = page.Items?.[0]?.finished_at as string | undefined;
      if (!at || started - Date.parse(at) < 60_000) {
        return undefined;
      }
      // Data of older runs is not read again
      for (const name of await caches.keys()) {
        if (name.startsWith(PREFIX) && name !== CVES && name !== PREFIX + at) {
          await caches.delete(name);
        }
      }
      return at;
    })
    .catch(() => undefined);
  return finished;
}

// Cache Storage needs a URL per item
const url = (key: string) =>
  `https://${TABLE}.invalid/${encodeURIComponent(key)}`;

async function fromCache(
  name: string,
  key: string,
): Promise<unknown[] | undefined> {
  try {
    const items: unknown = await (
      await (await caches.open(name)).match(url(key))
    )?.json();
    return Array.isArray(items) ? items : undefined;
  } catch {
    return undefined;
  }
}

async function toCache(name: string, key: string, items: unknown[]) {
  try {
    const cache = await caches.open(name);
    if (name === CVES && (await cache.keys()).length >= CVES_MAX) {
      await caches.delete(name);
      return;
    }
    await cache.put(url(key), new Response(JSON.stringify(items)));
  } catch {
    // Cache Storage full or not available (e.g. private mode)
  }
}

// A key cached for any run - without it the query need not wait for the run
async function cachedAnywhere(key: string): Promise<boolean> {
  try {
    return (await caches.match(url(key))) !== undefined;
  } catch {
    return false;
  }
}

// Items from the browser cache or from DynamoDB (then cached).
// total: cve_total of the scan of a CVES partition - only a complete one is
// kept, an eventually consistent read may miss items
async function read<T>(
  key: string,
  pk: string,
  skRange?: [string, string],
  total?: number,
): Promise<T[]> {
  const forever = total !== undefined && !skRange;
  const run = forever ? undefined : finishedRun();
  const early =
    forever || (await cachedAnywhere(key)) ? undefined : query<T>(pk, skRange);
  // Rejections are handled below, after the run is known
  early?.catch(() => undefined);
  const at = await run;
  const name = forever ? CVES : at && PREFIX + at;
  const complete = (items: unknown[]) => !forever || items.length === total;
  const saved = name && !early ? await fromCache(name, key) : undefined;
  if (saved && complete(saved)) {
    return saved as T[];
  }
  const items = await (early ?? query<T>(pk, skRange));
  if (name && complete(items)) {
    await toCache(name, key, items);
  }
  return items;
}

// read() memoized per page view - a failed read is tried again next time
const cache = new Map<string, Promise<unknown[]>>();

// shortcut: removes the localStorage cache of the first version (Dec 2026),
// delete in 2027
try {
  Object.keys(localStorage)
    .filter((key) => key.startsWith(`${TABLE}:`))
    .forEach((key) => localStorage.removeItem(key));
} catch {
  // localStorage not available
}

export function load<T>(
  pk: string,
  skRange?: [string, string],
  total?: number,
): Promise<T[]> {
  const key = JSON.stringify([pk, skRange]);
  if (!cache.has(key)) {
    cache.set(
      key,
      read<T>(key, pk, skRange, total).catch((error: unknown) => {
        cache.delete(key);
        throw error;
      }),
    );
  }
  return cache.get(key) as Promise<T[]>;
}
