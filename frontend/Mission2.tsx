import React, { useState, useEffect, useRef } from "react";
import {
  FlaskConical,
  Send,
  Play,
  CheckCircle2,
  XCircle,
  ChevronDown,
} from "lucide-react";
import "./mission2.css";

type Batch = {
  batch_id: string;
  created_at: string;
  logs: Record<string, unknown>[];
  pow_nonce: number;
  public_key: string;
  signature: string;
};
type Check = { label: string; code: number; cause: string; body: Batch };
type Row = Omit<Check, "body"> & {
  actual?: number;
  reason?: string;
  pass?: boolean;
};
const alter = (s: string) => (s.startsWith("A") ? "B" : "A") + s.slice(1);

function cases(batch: Batch, invalid: number, all: boolean): Check[] {
  const valid = {
    label: "Fresh batch",
    code: 202,
    cause: "accepted",
    body: batch,
  };
  if (!all) return [valid];
  const logs = [
    { ...batch.logs[0], action: "changed" },
    ...batch.logs.slice(1),
  ];
  return [
    {
      label: "Empty logs",
      code: 422,
      cause: "structure",
      body: { ...batch, logs: [] },
    },
    {
      label: "Insufficient work",
      code: 429,
      cause: "pow",
      body: { ...batch, pow_nonce: invalid },
    },
    {
      label: "Changed event",
      code: 422,
      cause: "hash",
      body: { ...batch, logs },
    },
    {
      label: "Untrusted key",
      code: 403,
      cause: "key",
      body: { ...batch, public_key: alter(batch.public_key) },
    },
    {
      label: "Bad signature",
      code: 403,
      cause: "signature",
      body: { ...batch, signature: alter(batch.signature) },
    },
    {
      label: "Old timestamp",
      code: 422,
      cause: "clock",
      body: {
        ...batch,
        created_at: new Date(
          Date.parse(batch.created_at) - 300000,
        ).toISOString(),
      },
    },
    {
      label: "Two errors · work checked first",
      code: 429,
      cause: "pow",
      body: { ...batch, logs, pow_nonce: invalid },
    },
    valid,
    { label: "Same batch again", code: 409, cause: "replay", body: batch },
  ];
}

export default function Mission2({
  visible,
  refresh,
}: {
  visible: boolean;
  refresh: () => Promise<void>;
}) {
  const [enabled, setEnabled] = useState(false),
    [busy, setBusy] = useState(false);
  const [rows, setRows] = useState<Row[]>([]),
    [error, setError] = useState(""),
    [id, setId] = useState("");
  const [expanded, expand] = useState(true);
  const lock = useRef(false);
  useEffect(() => {
    if (!["localhost", "127.0.0.1", "[::1]"].includes(location.hostname))
      return;
    fetch("/dev/mission2", { cache: "no-store" })
      .then(async (r) => setEnabled(r.ok && (await r.json()).mode === "dev"))
      .catch(() => setEnabled(false));
  }, []);
  async function run(all: boolean) {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    setRows([]);
    setError("");
    setId("");
    expand(true);
    let sending = false;
    try {
      const prep = await fetch("/dev/mission2", {
        method: "POST",
        headers: { "X-Veritas-Test": "mission2" },
        cache: "no-store",
        redirect: "error",
        signal: AbortSignal.timeout(8000),
      });
      if (!prep.ok) {
        setError("Generator unavailable · HTTP " + prep.status);
        return;
      }
      const { batch, invalid_nonce } = await prep.json();
      if (batch?.logs?.length !== 3 || !Number.isInteger(invalid_nonce))
        throw Error();
      const tests = cases(batch, invalid_nonce, all);
      setId(batch.batch_id);
      const results: Row[] = tests.map(({ label, code, cause }) => ({
        label,
        code,
        cause,
      }));
      setRows([...results]);
      sending = true;
      for (const [i, t] of tests.entries()) {
        const response = await fetch("/ingest/batch", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(t.body),
          redirect: "error",
          signal: AbortSignal.timeout(10000),
        });
        const data = await response.json().catch(() => null);
        const allowed = [
          "structure",
          "pow",
          "hash",
          "key",
          "signature",
          "clock",
          "replay",
        ];
        const accepted =
          (response.status === 202 || response.status === 200) &&
          data?.accepted === 3 &&
          data?.batch_id === batch.batch_id;
        const reason = accepted
          ? "accepted"
          : allowed.includes(data?.detail)
            ? data.detail
            : "unexpected reply";
        const pass =
          t.code === 202
            ? accepted
            : response.status === t.code && reason === t.cause;
        results[i] = { ...results[i], actual: response.status, reason, pass };
        setRows([...results]);
        if (response.status >= 500) {
          setError("Server error. Remaining requests stopped.");
          break;
        }
        if (i < tests.length - 1)
          await new Promise((resolve) => setTimeout(resolve, 350));
      }
    } catch {
      setError(
        sending
          ? "Connection lost. Check the counters before retrying."
          : "Could not prepare a signed batch. Check the local API.",
      );
    } finally {
      setBusy(false);
      lock.current = false;
      await refresh();
    }
  }
  if (!enabled || !visible) return null;
  const done = rows.filter((r) => r.actual !== undefined).length,
    passed = rows.filter((r) => r.pass).length;
  const accepted = rows.filter((r) => r.reason === "accepted").length;
  const rejected = rows.filter(
    (r) =>
      r.reason && r.reason !== "accepted" && r.reason !== "unexpected reply",
  ).length;
  return (
    <section className="lesson">
      <div className="lesson-head">
        <div>
          <h2>
            <FlaskConical /> Mission 2 <small>LOCAL TEST</small>
          </h2>
          <p>
            Send signed practice data. Each run writes real records to the local
            database.
          </p>
        </div>
        <div className="lesson-buttons">
          <button disabled={busy} onClick={() => run(false)}>
            <Send size={15} />
            Send 3 events
          </button>
          <button className="action" disabled={busy} onClick={() => run(true)}>
            <Play size={15} />
            Run 9 checks
          </button>
        </div>
      </div>
      {error && (
        <p role="alert" className="amber">
          {error}
        </p>
      )}
      {busy && !rows.length && (
        <p role="status">Generating and checking the signed batch…</p>
      )}
      {rows.length > 0 && (
        <>
          <button
            className="lesson-summary"
            aria-expanded={expanded}
            onClick={() => expand(!expanded)}
          >
            <strong
              aria-live="polite"
              className={
                busy ? "cyan" : passed === rows.length ? "green" : "amber"
              }
            >
              {busy
                ? done + " / " + rows.length + " completed"
                : passed + " / " + rows.length + " passed"}
            </strong>
            <span>
              {accepted} accepted · {rejected} rejected
            </span>
            <ChevronDown size={16} />
          </button>
          {expanded && (
            <div>
              <small>
                Batch <code>{id}</code> · A correct rejection passes the check.
              </small>
              <div className="case-list">
                {rows.map((r, i) => (
                  <div key={r.label} className="case">
                    <span>{r.label}</span>
                    <code>
                      Expect {r.code === 202 ? "200/202" : r.code} · {r.cause}
                    </code>
                    {r.actual !== undefined ? (
                      <b className={r.pass ? "green" : "red"}>
                        {r.pass ? (
                          <CheckCircle2 size={15} />
                        ) : (
                          <XCircle size={15} />
                        )}{" "}
                        {r.actual} · {r.reason}
                      </b>
                    ) : (
                      <small>
                        {busy
                          ? i === done
                            ? "Sending…"
                            : "Waiting"
                          : "Not sent"}
                      </small>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}
