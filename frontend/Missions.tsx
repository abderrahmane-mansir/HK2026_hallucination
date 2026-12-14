import React, { useEffect, useState, useRef } from "react";
import {
  FlaskConical,
  Play,
  ChevronDown,
  CheckCircle2,
  XCircle,
} from "lucide-react";
import { parse, reader, prove } from "./telemetry";
import "./missions.css";

const titles = [
  "Archive a batch",
  "Check integrity",
  "Test privacy",
  "Measure performance",
];
const descriptions = [
  "Send 5 events with synthetic secrets. Check masking, membership and archive delivery.",
  "Read the latest scan and incidents. A manual scan requires the jury token. No files are damaged.",
  "Create one unique practice subject. Test access rules and inspect the audit trail.",
  "Send 10 batches of 50 events. This small browser test includes network time and is separate from the 60-second jury benchmark.",
];
const paths = ["storage", "integrity", "evidence", "ingestion"];
type Line = { label: string; value: string; pass?: boolean };
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
async function fetchData(
  path: string,
  headers: Record<string, string> = {},
  body?: object,
  expected = 200,
) {
  const res = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: body
      ? { ...headers, "Content-Type": "application/json" }
      : headers,
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(path === "/integrity/verify" ? 26000 : 12000),
  });
  if (res.status !== expected && !(path === "/integrity/verify" && res.status === 202))
    throw Error(
      "HTTP " + res.status + " · " + path.split(/[?]/)[0].split("/")[1],
    );
  return res.json();
}
async function measurements() {
  const r = await fetch("/metrics", {
    cache: "no-store",
    signal: AbortSignal.timeout(6000),
  });
  if (!r.ok) throw Error("Metrics unavailable");
  return reader(parse(await r.text()));
}
const investigator = {
  "X-HK-Role": "investigator",
  "X-HK-Case-ID": "LOCAL-PRACTICE",
  "X-HK-Reason": "Validate a generated development batch",
};
const search = (id: string) => "/forensics/search?q=" + encodeURIComponent(id);
async function send(lesson: number) {
  const { batch } = await fetchData(
    "/dev/mission2?lesson=" + lesson,
    { "X-Veritas-Test": "mission2" },
    {},
  );
  const start = performance.now();
  const receipt = await fetchData("/ingest/batch", {}, batch, 202);
  if (
    receipt.batch_id !== batch.batch_id ||
    receipt.events !== batch.logs.length
  )
    throw Error("Unexpected ingestion receipt");
  return {
    id: receipt.batch_id,
    log: batch.logs[0].log_id,
    subject: batch.logs[0].subject_id,
    ms: performance.now() - start,
    n: receipt.events,
  };
}

export default function Missions({
  page,
  refresh,
}: {
  page: number;
  refresh: () => Promise<void>;
}) {
  const [enabled, enable] = useState(false),
    [running, start] = useState(false),
    [last, save] = useState<Record<number, Line[]>>({});
  const [sample, remember] = useState<{ id: string; subject: string }>(),
    [action, ask] = useState(""),
    [expanded, show] = useState(true);
  const lock = useRef(false);
  const lesson =
    page === 3 ? 3 : page === 4 ? 4 : page === 5 ? 5 : page === 1 ? 6 : 0;
  useEffect(() => {
    if (["localhost", "127.0.0.1", "[::1]"].includes(location.hostname))
      fetch("/dev/mission2", { cache: "no-store" })
        .then(async (r) => enable(r.ok && (await r.json()).mode === "dev"))
        .catch(() => enable(false));
  }, []);
  useEffect(() => {
    ask("");
    show(true);
  }, [page]);
  if (!enabled || page === 2) return null;
  if (!lesson)
    return (
      <section className="practice-nav">
        {titles.map((t, i) => (
          <a href={"#" + paths[i]} key={t}>
            <span>Mission {i + 3}</span>
            {t}
          </a>
        ))}
      </section>
    );
  const lines = last[lesson] || [];
  async function run(mode = "test", fields?: FormData) {
    if (lock.current) return;
    lock.current = true;
    start(true);
    ask("");
    show(true);
    const report: Line[] = [];
    function line(label: string, value: string, pass?: boolean) {
      report.push({ label, value, pass });
      save((prev) => ({ ...prev, [lesson]: [...report] }));
    }
    save((prev) => ({ ...prev, [lesson]: [] }));
    try {
      if (lesson === 3) {
        const before = (await measurements())("secret_redactions_total");
        const b = await send(3);
        line("5 synthetic events · HTTP 202", b.id, true);
        let evidence = await fetchData(search(b.log), investigator);
        const checked = await prove(evidence.merkle_proof);
        line(
          "Browser SHA-256 proof",
          checked?.valid ? "Matches root" : "Unverified",
          !!checked?.valid,
        );
        const masked =
          evidence.log?.decrypted === false &&
          evidence.log.content.includes("[SECRET-");
        line(
          "Masked search",
          masked ? "Marker returned" : "Check masking",
          masked,
        );
        const after = (await measurements())("secret_redactions_total");
        line(
          "Redactions during run",
          before != null && after != null ? String(after - before) : "Unknown",
          before != null && after != null ? after > before : undefined,
        );
        const end = performance.now() + 5500;
        while (
          evidence.custody.storage_nodes.length < 3 &&
          performance.now() < end
        ) {
          await sleep(600);
          evidence = await fetchData(search(b.log), investigator);
        }
        const copies = evidence.custody.storage_nodes as string[];
        line(
          "Verified writes reported",
          copies.join(" · ") || "Still queued",
          ["n1", "n2", "n3"].every((n) => copies.includes(n)),
        );
        const storage = await fetchData("/storage/status");
        for (const n of ["n2", "n3"]) {
          const x = storage.nodes[n];
          line(
            n.toUpperCase() + " retention",
            x.healthy
              ? (x.object_lock_mode || "Unknown") +
                  " · " +
                  (x.retention_days ?? "—") +
                  " days"
              : "Unavailable",
            x.healthy &&
              x.object_lock_mode === "COMPLIANCE" &&
              x.retention_days >= 365,
          );
        }
      } else if (lesson === 4) {
        if (mode === "scan") {
          const scan = await fetchData("/integrity/verify",
            { Authorization: "Bearer " + fields?.get("token") }, {});
          line("Manual scan", scan.status === "scheduled" ? "Scheduled" :
            scan.objects_verified + " checked · " + scan.corrupt + " corrupt",
            scan.status === "scheduled" ? undefined : scan.corrupt === 0);
        }
        const info = await fetchData("/integrity/status");
        const age = info.last_verification_at
          ? Math.max(0, (Date.now() - Date.parse(info.last_verification_at)) / 1000)
          : undefined;
        line(
          "Last archive check",
          age == null
            ? "Awaiting archived data"
            : age.toFixed(1) + " seconds ago",
          age == null ? undefined : age < 15,
        );
        line(
          "Open incidents",
          String(info.incidents_open),
          info.incidents_open === 0,
        );
        line("Closed incidents", String(info.restorations_total));
        for (const chain of ["custody", "audit"]) {
          const ok = info.last_pass?.[chain + "_chain_valid"];
          line(
            chain + " chain · backend",
            ok === true ? "Valid" : ok === false ? "Invalid" : "Unknown",
            ok,
          );
        }
      } else if (lesson === 5) {
        if (mode === "test") {
          const b = await send(5);
          if (!/^practice-[0-9a-f]{24}$/.test(b.subject))
            throw Error("Expected a fresh practice subject");
          remember({ id: b.log, subject: b.subject });
          line("Practice log ID", b.log);
          const path = search(b.log);
          for (const name of Object.keys(investigator)) {
            const headers: Record<string, string> = { ...investigator };
            delete headers[name];
            await fetchData(path, headers, undefined, 403);
            line("Missing " + name, "403 denied", true);
          }
          await fetchData(path + "&limit=101", investigator, undefined, 403);
          line("Oversized export", "403 denied", true);
          const res = await fetchData(path, investigator);
          line(
            "Masked result",
            res.log.decrypted ? "Exposed" : "Masked",
            res.log.decrypted === false,
          );
          const proof = await prove(res.merkle_proof);
          line(
            "Browser proof",
            proof?.valid ? "Matches" : "Unverified",
            proof?.valid,
          );
        } else if (mode === "audit") {
          const info = await fetchData("/audit/access?limit=8", investigator);
          for (const row of info.entries)
            line(
              "#" + row.seq + " · " + row.action,
              row.result + " · " + new Date(row.at).toLocaleTimeString(),
            );
          if (!info.entries.length) line("Audit", "No records");
        } else if (sample) {
          const approvals = {
            "X-HK-Approval-A": String(fields?.get("a")),
            "X-HK-Approval-B": String(fields?.get("b")),
          };
          const path = search(sample.id);
          if (mode === "erase") {
            const original = await fetchData(path, investigator);
            const receipt = await fetchData(
              "/privacy/erase/" + sample.subject,
              { ...approvals, Authorization: "Bearer " + fields?.get("token") },
              {},
            );
            line(
              "Erasure receipt",
              receipt.status === "erased" ? "Key destroyed" : "Already erased",
              ["erased", "already_erased"].includes(receipt.status),
            );
            const status = await fetchData("/privacy/status/" + sample.subject);
            const after = await fetchData(path, {
              ...investigator,
              ...approvals,
            });
            line(
              "Approved read after erasure",
              after.log.decrypted ? "Still readable" : "Blocked",
              status.erased && after.log.decrypted === false,
            );
            const check = await prove(after.merkle_proof);
            const same =
              check?.valid &&
              original.merkle_proof.root === after.merkle_proof.root;
            line(
              "Membership after erasure",
              same ? "Unchanged" : "Check proof",
              same,
            );
          } else {
            await fetchData(
              path,
              {
                ...investigator,
                "X-HK-Approval-A": approvals["X-HK-Approval-A"],
              },
              undefined,
              403,
            );
            line("One approval", "403 denied", true);
            const res = await fetchData(path, {
              ...investigator,
              ...approvals,
            });
            line(
              "Two approvals",
              res.log.decrypted ? "Readable · content withheld" : "Masked",
              res.log.decrypted === true,
            );
          }
        }
      } else {
        const ms: number[] = [];
        const start = performance.now();
        let n = 0;
        for (let i = 0; i < 10; i++) {
          const b = await send(6);
          ms.push(b.ms);
          n += b.n;
          line(
            "Batch " + (i + 1),
            "202 · " + b.n + " events · " + b.ms.toFixed(1) + " ms",
            true,
          );
        }
        line(
          "End-to-end rate including generation",
          Math.round((n * 1000) / (performance.now() - start)) + " events/s",
        );
        line("Slowest browser request", Math.max(...ms).toFixed(1) + " ms");
        line("Jury load target", "Not evaluated by this test");
      }
    } catch (err) {
      line(
        "Stopped",
        err instanceof Error && err.message.startsWith("HTTP")
          ? err.message
          : "Request failed or timed out. Check the API.",
        false,
      );
    } finally {
      lock.current = false;
      start(false);
      await refresh();
    }
  }
  return (
    <section className="lesson">
      <div className="lesson-head">
        <div>
          <h2>
            <FlaskConical />
            Mission {lesson} · {titles[lesson - 3]}
          </h2>
          <p>{descriptions[lesson - 3]}</p>
        </div>
        <div className="lesson-buttons">
          <button className="action" disabled={running} onClick={() => run()}>
            <Play size={14} />
            {
              [
                "Send test batch",
                "Check recovery",
                "Run privacy checks",
                "Run 500 events",
              ][lesson - 3]
            }
          </button>
          {lesson === 4 && (
            <button disabled={running} onClick={() => ask("scan")}>
              Verify now
            </button>
          )}
          {lesson === 5 && (
            <>
              <button disabled={running} onClick={() => run("audit")}>
                View audit
              </button>
              {sample && (
                <>
                  <button disabled={running} onClick={() => ask("read")}>
                    Test approvals
                  </button>
                  <button disabled={running} onClick={() => ask("erase")}>
                    Erase practice subject
                  </button>
                </>
              )}
            </>
          )}
        </div>
      </div>
      {action && (
        <form
          key={action}
          className="practice-form"
          autoComplete="off"
          onSubmit={(e) => {
            e.preventDefault();
            const fields = new FormData(e.currentTarget);
            e.currentTarget.reset();
            run(action, fields);
          }}
        >
          {action === "erase" && (
            <label className="amber">
              <input required type="checkbox" />
              Permanently erase only the new practice subject for log{" "}
              {sample?.id}
            </label>
          )}
          {action !== "read" && (
            <label>
              Jury token
              <input type="password" name="token" autoComplete="off" required />
            </label>
          )}
          {action !== "scan" &&
            ["a", "b"].map((x) => (
              <label key={x}>
                Approval {x.toUpperCase()}
                <input type="password" autoComplete="off" name={x} required />
              </label>
            ))}
          <button type="submit">
            {action === "erase" ? "Confirm erasure" : "Run"}
          </button>
          <button type="button" onClick={() => ask("")}>
            Cancel
          </button>
        </form>
      )}
      {running && <p role="status">Running local checks…</p>}
      {!!lines.length && (
        <>
          <button
            className="lesson-summary"
            aria-expanded={expanded}
            onClick={() => show(!expanded)}
          >
            <b
              className={lines.some((x) => x.pass === false) ? "amber" : "cyan"}
            >
              {lines.some((x) => x.pass === false)
                ? "Review results"
                : "Results"}
            </b>
            {lines.length} observations <ChevronDown size={16} />
          </button>
          {expanded &&
            lines.map(({ label, value, pass }, i) => (
              <div className="row" key={i}>
                <span>{label}</span>
                <b className="observation">
                  {value}
                  {pass === true ? (
                    <CheckCircle2 className="green" size={16} />
                  ) : pass === false ? (
                    <XCircle className="red" size={16} />
                  ) : null}
                </b>
              </div>
            ))}
        </>
      )}
    </section>
  );
}
