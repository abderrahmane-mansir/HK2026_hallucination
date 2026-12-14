export type Sample = {
  key: string;
  labels: Record<string, string>;
  value: number;
};
export type Point = {
  time: number;
  received?: number;
  accepted?: number;
  rejected?: number;
};
export type Result = { data?: any; error?: string };
export type Snapshot = {
  metrics: Sample[];
  health: Result;
  storage: Result;
  integrity: Result;
  metricError?: string;
  time: number;
};
export function parse(text: string): Sample[] {
  const rows: Sample[] = [];
  for (const line of text.split("\n")) {
    const m = line.match(
      /^(hk_\w+|process_start_time_seconds)(?:\{(.*)\})?\s+(\S+)/,
    );
    if (!m || !Number.isFinite(+m[3])) continue;
    const labels = Object.fromEntries(
      Array.from((m[2] || "").matchAll(/(\w+)="([^"]*)"/g), (x) => [
        x[1],
        x[2],
      ]),
    );
    rows.push({ key: m[1].replace(/^hk_/, ""), labels, value: +m[3] });
  }
  return rows;
}
export const reader =
  (rows: Sample[]) =>
  (name: string, labels: Record<string, string> = {}) => {
    const found = rows.filter(
      (r) =>
        r.key === name &&
        Object.entries(labels).every(([k, v]) => r.labels[k] === v),
    );
    return found.length ? found.reduce((a, r) => a + r.value, 0) : undefined;
  };
export function rates(s: Snapshot, last?: Snapshot): Point {
  const time = s.time,
    now = reader(s.metrics);
  if (!last || last.metricError || s.metricError || time <= last.time)
    return { time };
  const prev = reader(last.metrics);
  if (prev("process_start_time_seconds") !== now("process_start_time_seconds"))
    return { time };
  function rate(key: string, labels?: Record<string, string>) {
    const a = now(key, labels),
      b = prev(key, labels);
    if (a != null && b != null && a >= b)
      return ((a - b) * 1000) / (time - last!.time);
  }
  return {
    time,
    received: rate("logs_received_total"),
    accepted: rate("logs_accepted_total"),
    rejected: rate("batches_total", { result: "rejected" }),
  };
}
export function percentile(
  samples: Sample[],
  q: number,
  metric = "ingestion_seconds",
) {
  const buckets = samples
    .filter((x) => x.key === metric + "_bucket")
    .sort((a, b) => parseFloat(a.labels.le) - parseFloat(b.labels.le));
  const n = reader(samples)(metric + "_count");
  if (!n || !buckets.some((b) => b.labels.le === "+Inf" && b.value === n))
    return;
  let lower = 0,
    count = 0;
  for (const b of buckets) {
    const upper = Number(b.labels.le);
    if (b.value < count) return;
    if (b.value >= n * q) {
      if (!Number.isFinite(upper)) return "> " + lower * 1000 + " ms";
      return (
        "≈ " +
        (
          (lower + ((upper - lower) * (n * q - count)) / (b.value - count)) *
          1000
        ).toFixed(2) +
        " ms"
      );
    }
    count = b.value;
    lower = upper;
  }
}
export const failure = (status: number) =>
  status === 501
    ? "Not implemented · 501"
    : [401, 403].includes(status)
      ? "Unauthorized · " + status
      : status === 404
        ? "No matching records · 404"
        : "Request failed · " + status;
async function read(path: string): Promise<Result> {
  try {
    const r = await fetch("/" + path, {
      cache: "no-store",
      signal: AbortSignal.timeout(6500),
    });
    if (!r.ok && !(path === "health" && r.status === 503))
      return { error: failure(r.status) };
    if (path === "metrics") {
      const data = parse(await r.text());
      return data.some((r) => r.key !== "process_start_time_seconds")
        ? { data }
        : { error: "No measurements" };
    }
    const data = await r.json();
    if (
      !data ||
      typeof data !== "object" ||
      (path === "health" &&
        (!data.dependencies ||
          !["healthy", "degraded", "unhealthy"].includes(data.status))) ||
      (path === "storage/status" && !data.nodes)
    )
      return { error: "Invalid response" };
    return { data };
  } catch (e) {
    return {
      error:
        e instanceof SyntaxError ? "Invalid response" : "Backend disconnected",
    };
  }
}
export async function scrape(): Promise<Snapshot> {
  const [health, m, storage, integrity] = await Promise.all(
    ["health", "metrics", "storage/status", "integrity/status"].map(read),
  );
  return {
    health,
    metrics: m.data || [],
    metricError: m.error,
    storage,
    integrity,
    time: Date.now(),
  };
}
export const hex = (x: unknown): x is string =>
  typeof x === "string" && /^[a-f0-9]{64}$/.test(x);
export async function prove(p: any) {
  if (
    !hex(p?.leaf_hash) ||
    !hex(p.root) ||
    !Array.isArray(p.siblings) ||
    p.siblings.length > 9 ||
    !globalThis.crypto?.subtle
  )
    return;
  let current: string = p.leaf_hash;
  const steps = [];
  for (const s of p.siblings) {
    if (!hex(s?.hash) || !["left", "right"].includes(s.position)) return;
    const pair = s.position === "left" ? [s.hash, current] : [current, s.hash];
    const bytes = Uint8Array.from(pair.join("").match(/../g)!, (v) =>
      parseInt(v, 16),
    );
    current = Array.from(
      new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
      (b) => b.toString(16).padStart(2, "0"),
    ).join("");
    steps.push({ pair, parent: current, position: s.position });
  }
  return { steps, current, valid: current === p.root };
}
