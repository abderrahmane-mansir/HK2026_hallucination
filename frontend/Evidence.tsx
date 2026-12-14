import React, { useState } from "react";
import { Search, Copy, Fingerprint, LockKeyhole, GitFork } from "lucide-react";
import { failure, hex, prove } from "./telemetry";

function FingerprintValue({ value }: { value: any }) {
  const [message, set] = useState("");
  if (!hex(value)) return <>Unavailable</>;
  return (
    <div className="hash">
      <code>{value}</code>
      <button
        aria-label="Copy fingerprint"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(value);
            set("Copied");
          } catch {
            set("Select to copy");
          }
          setTimeout(() => set(""), 1800);
        }}
      >
        {message || <Copy size={15} />}
      </button>
    </div>
  );
}
const verdict = (b: unknown) =>
  b === true ? "Valid" : b === false ? "Invalid" : "Unavailable";
const safe = (x: any) =>
  typeof x === "string" && /^[a-zA-Z0-9_.:+-]{1,100}$/.test(x)
    ? x
    : "Unavailable";
export default function Evidence() {
  const [result, set] = useState<any>(),
    [msg, note] = useState(""),
    [busy, wait] = useState(false);
  async function search(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget,
      f = new FormData(form),
      field = (k: string) => String(f.get(k)).trim();
    const q = field("query");
    if (
      !/^(?:[a-f0-9]{16}|[a-f0-9]{64}|[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})$/i.test(
        q,
      )
    ) {
      note("Enter a UUID, a 16-character pseudonym or a SHA-256 hash.");
      set(null);
      return;
    }
    set(null);
    note("");
    wait(true);
    try {
      const r = await fetch("/forensics/search?q=" + encodeURIComponent(q), {
        cache: "no-store",
        redirect: "error",
        signal: AbortSignal.timeout(8000),
        headers: {
          "X-HK-Role": "investigator",
          "X-HK-Case-ID": field("case"),
          "X-HK-Reason": field("reason"),
        },
      });
      if (!r.ok) {
        note(failure(r.status));
        return;
      }
      if (r.status === 204) {
        note("No matching records");
        return;
      }
      const data = await r.json();
      if (!data || (Array.isArray(data) && !data.length)) {
        note("No matching records");
        return;
      }
      const c = data.custody,
        p = data.merkle_proof;
      if (!c || !data.log || !p) {
        note("Insufficient evidence · expected a single forensic proof");
        return;
      }
      const proof = await prove(p).catch(() => undefined);
      set({
        proof,
        leaf: p.leaf_hash,
        root: p.root,
        reported: p.valid,
        hashes: [
          ["Original payload", data.payload_hash ?? c.payload_hash],
          ["Previous custody", c.previous_hash],
          ["Current custody", c.current_hash],
        ],
        fields: [
          ["Batch ID", safe(c.batch_id)],
          ["Log ID", safe(data.log.log_id)],
          ["Source module", safe(c.source_module)],
          ["Received", safe(c.received_at)],
          [
            "Storage nodes",
            Array.isArray(c.storage_nodes)
              ? c.storage_nodes
                  .filter((x: string) => ["n1", "n2", "n3"].includes(x))
                  .join(", ") || "None"
              : "Unavailable",
          ],
          ["Signature · backend", verdict(c.signature_valid)],
          ["Custody chain · backend", verdict(c.chain_valid)],
          ["Integrity · backend", safe(c.integrity_status)],
        ],
      });
      form.reset();
    } catch (err) {
      note(
        err instanceof SyntaxError
          ? "Invalid response"
          : "Request failed · check the connection and header values",
      );
    } finally {
      wait(false);
    }
  }
  return (
    <>
      <section>
        <h2>
          <Search />
          Authorized search
        </h2>
        <p>
          Investigator access only. Searches can be audited. Use a case
          reference and a non-personal reason. Only masked evidence is
          requested.
        </p>
        <form onSubmit={search} autoComplete="off">
          <label>
            Log ID, batch ID, pseudonymous IP or hash
            <input
              name="query"
              placeholder="UUID or fingerprint"
              maxLength={64}
              required
            />
          </label>
          <label>
            Case ID
            <input
              name="case"
              required
              pattern=".*\S.*"
              placeholder="Case reference"
            />
          </label>
          <label>
            Reason · 20–300 characters
            <input
              name="reason"
              required
              minLength={20}
              maxLength={300}
              placeholder="Purpose of investigation"
            />
          </label>
          <button className="action" disabled={busy}>
            <Search size={16} />
            {busy ? "Searching…" : "Search"}
          </button>
        </form>
        <div role="status">{msg && <p className="warning">{msg}</p>}</div>
      </section>
      {!result ? (
        <section className="empty">
          <LockKeyhole size={34} />
          <h2>No evidence loaded</h2>
          <p>
            Submit an authorized query to inspect the custody record and Merkle
            path.
          </p>
        </section>
      ) : (
        <>
          <section>
            <h2>
              <Fingerprint />
              Evidence record
            </h2>
            {result.fields.map(([k, v]: string[]) => (
              <div className="row" key={k}>
                {k}
                <code>{v}</code>
              </div>
            ))}
            <details>
              <summary>Payload & custody fingerprints</summary>
              {result.hashes.map(([k, v]: string[]) => (
                <div key={k}>
                  <p>{k}</p>
                  <FingerprintValue value={v} />
                </div>
              ))}
            </details>
          </section>
          <section>
            <h2>
              <GitFork />
              Merkle membership
            </h2>
            <p>
              Backend report · {verdict(result.reported)} &nbsp; / &nbsp;
              Browser recomputation · {verdict(result.proof?.valid)}
            </p>
            <p>Original leaf</p>
            <FingerprintValue value={result.leaf} />
            {result.proof?.steps.map((s: any, i: number) => (
              <details key={i}>
                <summary>
                  ↓ Level {i + 1} · sibling on the {s.position}
                </summary>
                {s.pair.map((v: string, n: number) => (
                  <div key={n}>
                    <p>{n ? "Right" : "Left"} input</p>
                    <FingerprintValue value={v} />
                  </div>
                ))}
                <p>SHA-256 of the two concatenated 32-byte inputs</p>
                <FingerprintValue value={s.parent} />
              </details>
            ))}
            <p>Calculated root</p>
            <FingerprintValue value={result.proof?.current} />
            <p>Reported root</p>
            <FingerprintValue value={result.root} />
            <p>
              Matching hashes establish membership in the supplied root. They
              cannot establish the truth of the event or independently
              authenticate that root.
            </p>
          </section>
        </>
      )}
    </>
  );
}
