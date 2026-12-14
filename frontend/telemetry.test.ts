import { parse, reader, percentile, rates, prove, Snapshot } from "./telemetry";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
const snapshot = (time: number, count: number, start = 1): Snapshot => ({
  time,
  health: {},
  storage: {},
  integrity: {},
  metrics: parse(
    "process_start_time_seconds " +
      start +
      "\nhk_logs_received_total " +
      count +
      '\nhk_batches_total{result="rejected"} 0',
  ),
});
test("zero, missing series, elapsed time and restart", () => {
  const a = snapshot(1000, 12),
    b = snapshot(3000, 26);
  assert.equal(reader(a.metrics)("batches_total", { result: "rejected" }), 0);
  assert.equal(reader(a.metrics)("chain_valid"), undefined);
  assert.equal(rates(a).received, undefined);
  assert.equal(rates(b, a).received, 7);
  assert.equal(rates(snapshot(4000, 1), b).received, undefined);
  assert.equal(rates(snapshot(4000, 99, 2), b).received, undefined);
});
test("bucket interpolation and unbounded tails", () => {
  const h = parse(
    'hk_ingestion_seconds_bucket{le="0.05"} 8\nhk_ingestion_seconds_bucket{le="+Inf"} 10\nhk_ingestion_seconds_count 10',
  );
  assert.equal(percentile(h, 0.5), "≈ 31.25 ms");
  assert.equal(percentile(h, 0.99), "> 50 ms");
  assert.equal(percentile([], 0.99), undefined);
});
test("official Merkle vector and a changed leaf", async () => {
  const v = JSON.parse(
    readFileSync(
      process.env.HK_MERKLE_VECTOR ||
        "../../Phase 1 HK_2026/KIT/test-vectors/merkle.json",
      "utf8",
    ),
  );
  const p = {
    leaf_hash: v.proof.leaf_hex,
    root: v.root_hex,
    siblings: v.proof.siblings,
  };
  assert.equal((await prove(p))?.valid, true);
  assert.equal(
    (await prove({ ...p, leaf_hash: "0".repeat(64) }))?.valid,
    false,
  );
  assert.equal(await prove({ ...p, siblings: [{}] }), undefined);
});
