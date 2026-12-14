import React, { useState, useEffect, useRef, ReactNode } from "react";
import { createRoot } from "react-dom/client";
import {
  LayoutDashboard,
  Activity,
  ShieldCheck,
  Network,
  ScanLine,
  Fingerprint,
  PanelLeft,
  ChevronRight,
  Clock,
  RefreshCw,
  Pause,
  Play,
  Maximize,
  Code2,
  ArrowUpRight,
  Server,
  Database,
  HardDrive,
  Archive,
  LockKeyhole,
  Layers,
  Radio,
  Inbox,
  Timer,
  GitBranch,
  AlertTriangle,
  CheckCircle2,
  Shield,
  FileSearch,
  Boxes,
  Workflow,
  Info,
  ShieldAlert,
  LucideIcon,
} from "lucide-react";
import {
  reader,
  scrape,
  Snapshot,
  Point,
  percentile,
  rates,
} from "./telemetry";
import Missions from "./Missions";
import Mission2 from "./Mission2";
import Evidence from "./Evidence";
import "./style.css";

const pages = [
  "Command Center",
  "Live Ingestion",
  "Security Gateway",
  "Storage Topology",
  "Integrity & Recovery",
  "Evidence Explorer",
];
const icons = [
  LayoutDashboard,
  Activity,
  ShieldCheck,
  Network,
  ScanLine,
  Fingerprint,
];
const routes = [
  "overview",
  "ingestion",
  "security",
  "storage",
  "integrity",
  "evidence",
];
const getPage = () => Math.max(0, routes.indexOf(location.hash.slice(1)));
const nodes = ["hot", "n1", "n2", "n3"];
const policy = [
  "24-hour retention",
  "Versioning",
  "WORM COMPLIANCE · 365 days",
  "WORM COMPLIANCE · 365 days",
];
const titles = ["HOT", "N1", "N2", "N3", "Gateway"];
const names = [
  "TimescaleDB",
  "Warm MinIO",
  "Cold MinIO",
  "Cold MinIO",
  "FastAPI",
];
const symbols = [Database, HardDrive, Archive, Archive, Server];
const checks = [
  ["Structure", "422", "Required fields and 1–500 events per batch."],
  [
    "Proof of Work",
    "429",
    "The sender must solve a small computational puzzle.",
  ],
  [
    "Payload hash",
    "422",
    "Compare the fingerprint of the received events with the announced hash.",
  ],
  [
    "Trusted key",
    "403",
    "Match the sender key fingerprint against the configured authority.",
  ],
  [
    "ECDSA signature",
    "403",
    "Check that the trusted key signed these exact events.",
  ],
  [
    "Freshness",
    "422",
    "The batch creation time must be less than 120 seconds from server time.",
  ],
  [
    "Replay prevention",
    "409",
    "A previously accepted batch ID cannot be used again.",
  ],
];
const causes = [
  "structure",
  "pow",
  "hash",
  "key",
  "signature",
  "clock",
  "replay",
];
const fmt = (v?: number, unit = "") =>
  Number.isFinite(v)
    ? v!.toLocaleString("en-US", { maximumFractionDigits: 2 }) + unit
    : "—";
const time = (v: number, utc = false) =>
  new Date(v).toLocaleTimeString("en-GB", {
    timeZone: utc ? "UTC" : undefined,
  });
const tone = (v: string) =>
  v === "healthy"
    ? "green"
    : v === "unhealthy"
      ? "red"
      : v === "degraded"
        ? "amber"
        : "muted";
const cap = (v?: string) =>
  v ? v.charAt(0).toUpperCase() + v.slice(1) : "Unknown";
function Badge({ text, color = "muted" }: { text: string; color?: string }) {
  return (
    <span className={"badge " + color}>
      <i />
      {text}
    </span>
  );
}
function Panel({
  icon: Icon,
  title,
  link,
  children,
  tools,
}: {
  icon: LucideIcon;
  title: string;
  link?: number;
  children: ReactNode;
  tools?: ReactNode;
}) {
  return (
    <section>
      <header>
        <h2>
          <Icon />
          {title}
        </h2>
        {tools}
        {link != null && (
          <a
            className="jump"
            aria-label={"Open " + pages[link]}
            href={"#" + routes[link]}
          >
            <ArrowUpRight size={17} />
          </a>
        )}
      </header>
      {children}
    </section>
  );
}
function Rows({ list }: { list: [string, ReactNode][] }) {
  return (
    <>
      {list.map(([key, value]) => (
        <div className="row" key={key}>
          <span>{key}</span>
          <b>{value ?? "—"}</b>
        </div>
      ))}
    </>
  );
}
function Stats({
  items,
}: {
  items: [LucideIcon, string, ReactNode, string, string?][];
}) {
  return (
    <div className="stats">
      {items.map(([Icon, label, value, sub, color]) => (
        <section key={label}>
          <div className="statlabel">
            <Icon size={17} className={color || "cyan"} />
            {label}
          </div>
          <strong>{value}</strong>
          <small>{sub}</small>
        </section>
      ))}
    </div>
  );
}
function Diagram({
  s,
  select,
  active,
}: {
  s: Snapshot;
  select: (i: number) => void;
  active: number;
}) {
  const h = s.health.data;
  const status = (i: number) =>
    i === 4 ? h?.status : h?.dependencies?.[nodes[i]]?.status;
  function node(i: number) {
    const Icon = symbols[i],
      st = status(i);
    return (
      <button
        key={i}
        className={"node " + (active === i ? "chosen " : "") + tone(st)}
        aria-pressed={active === i}
        onClick={() => select(i)}
        title={cap(st)}
      >
        <Icon />
        <span>
          <b>{titles[i]}</b>
          <small>{names[i]}</small>
        </span>
        <i />
        <span className="sr">{cap(st)}</span>
      </button>
    );
  }
  return (
    <div className="map">
      <div className="root">{node(4)}</div>
      <svg
        className="wires"
        viewBox="0 0 800 60"
        preserveAspectRatio="none"
        aria-hidden="true"
      >
        <path d="M400 0V26 M100 60V38 Q100 26 112 26H688 Q700 26 700 38V60 M300 60V38 Q300 26 312 26 M500 60V38 Q500 26 488 26" />
        <circle cx="400" cy="26" r="4" />
      </svg>
      <div className="leaves">{nodes.map((_, i) => node(i))}</div>
    </div>
  );
}
function Chart({ history }: { history: Point[] }) {
  const [range, set] = useState(5),
    [hover, focus] = useState<number>(),
    [view, change] = useState<"both" | "accepted" | "received">("both");
  const last = history.at(-1)?.time || 0,
    first = last - range * 60000;
  const points = history.filter((x) => x.time >= first);
  const top = Math.max(
    1,
    ...points.flatMap((x) => [x.received || 0, x.accepted || 0]),
  );
  const x = (p: Point) => ((p.time - first) / (last - first)) * 800;
  const y = (n: number) => 136 - (132 * n) / top;
  const hit =
    hover != null
      ? points.reduce<Point | undefined>(
          (a, b) =>
            !a || Math.abs(x(b) - hover) < Math.abs(x(a) - hover) ? b : a,
          undefined,
        )
      : undefined;
  return (
    <Panel
      icon={Activity}
      title="Ingestion traffic"
      tools={
        <div className="tabs">
          {[1, 5, 15].map((n) => (
            <button key={n} aria-pressed={range === n} onClick={() => set(n)}>
              {n}m
            </button>
          ))}
        </div>
      }
    >
      <div className="legends">
        {(["received", "accepted"] as const).map((k) => (
          <button
            className={k === "accepted" ? "green" : "cyan"}
            key={k}
            aria-pressed={view === "both" || view === k}
            onClick={() => change(view === k ? "both" : k)}
          >
            <i />
            {cap(k)} <b>{fmt((hit || points.at(-1))?.[k])}/s</b>
          </button>
        ))}
      </div>
      <div
        className="chart"
        onPointerLeave={() => focus(undefined)}
        onPointerMove={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          focus(((e.clientX - r.left) / r.width) * 800);
        }}
      >
        <svg
          viewBox="0 0 800 142"
          preserveAspectRatio="none"
          role="img"
          aria-label="Events per second sampled in this browser"
        >
          {[0, 1, 2, 3, 4].map((n) => (
            <path className="grid" d={"M0 " + (4 + n * 33) + " H800"} key={n} />
          ))}
          {(["received", "accepted"] as const).map((k) => {
            let lastValid = false;
            const path = points
              .map((p) => {
                const n = p[k],
                  op = lastValid ? "L" : "M";
                lastValid = n != null;
                return n == null ? "" : op + x(p) + " " + y(n);
              })
              .join(" ");
            return view === "both" || view === k ? (
              <g key={k} className={k === "accepted" ? "green" : "cyan"}>
                <path
                  d={path}
                  stroke="currentColor"
                  strokeDasharray={k === "accepted" ? "6 5" : undefined}
                  strokeWidth={2.5}
                  fill="none"
                />
                {points
                  .slice(-1)
                  .map(
                    (p) =>
                      p[k] != null && (
                        <circle
                          key={p.time}
                          cx={x(p)}
                          cy={y(p[k]!)}
                          r="4"
                          fill="currentColor"
                        />
                      ),
                  )}
              </g>
            ) : null;
          })}
          {hit && <path d={"M" + x(hit) + " 0v140"} stroke="#839bbc" />}
        </svg>
        {[0, 1, 2, 3, 4].map((n) => (
          <small key={n} style={{ top: n * 25 + "%" }}>
            {new Intl.NumberFormat("en", {
              notation: "compact",
              maximumFractionDigits: 2,
            }).format((top * (4 - n)) / 4)}
          </small>
        ))}
        {!points.some((p) => p.received != null || p.accepted != null) && (
          <span>Awaiting two measurements</span>
        )}
      </div>
      <div className="axis">
        {[0, 1, 2, 3, 4].map((n) => (
          <small key={n}>{last ? time(first + range * 15000 * n) : "—"}</small>
        ))}
      </div>
      <small>
        Browser session · {hit ? time(hit.time) : "local time"} · events/s
      </small>
    </Panel>
  );
}
function Flow({ recovery = false }: { recovery?: boolean }) {
  const labels = recovery
    ? [
        "Verify N1",
        "Compare hash",
        "Detect incident",
        "Check N2",
        "Restore N1",
        "Close incident",
      ]
    : [
        "Source",
        "Validation",
        "Privacy protection",
        "Durable storage",
        "Replication",
        "Investigation",
      ];
  const glyphs = recovery
    ? [ScanLine, Fingerprint, AlertTriangle, Shield, HardDrive, CheckCircle2]
    : [Radio, ShieldCheck, LockKeyhole, Database, Boxes, FileSearch];
  return (
    <Panel
      icon={Workflow}
      title={recovery ? "Recovery sequence" : "Data lifecycle"}
      tools={<small>Architecture illustration</small>}
    >
      <div className="flow">
        {labels.map((label, i) => {
          const Icon = glyphs[i];
          return (
            <React.Fragment key={label}>
              {i > 0 && <ChevronRight size={15} />}
              <a
                href={
                  "#" +
                  routes[
                    (recovery ? [4, 5, 4, 3, 3, 4] : [1, 2, 2, 3, 3, 5])[i]
                  ]
                }
              >
                <Icon size={21} />
                {label}
              </a>
            </React.Fragment>
          );
        })}
      </div>
    </Panel>
  );
}

const initial: Snapshot = {
  time: 0,
  metrics: [],
  health: {},
  storage: {},
  integrity: {},
};
function App() {
  const [page, nav] = useState(getPage),
    [fold, collapse] = useState(false),
    [mobile, menu] = useState(false);
  const [s, update] = useState(initial),
    [history, record] = useState<Point[]>([]),
    [delay, interval] = useState(5),
    [paused, pause] = useState(false);
  const [clock, tick] = useState(Date.now),
    [success, mark] = useState(0),
    [busy, wait] = useState(false),
    [node, pick] = useState(0);
  const prev = useRef<Snapshot>(),
    running = useRef(false);
  const pendingRefresh = useRef(false);
  async function afterDemo() {
    if (running.current) pendingRefresh.current = true;
    else await refresh();
  }
  async function refresh() {
    if (running.current) return;
    running.current = true;
    wait(true);
    try {
      const next = await scrape(),
        point = rates(
          next,
          prev.current && next.time - prev.current.time < delay * 2000 + 7000
            ? prev.current
            : undefined,
        );
      prev.current = next;
      update(next);
      record((h) => [...h.filter((p) => next.time - p.time < 900000), point]);
      if (next.health.data && !next.metricError) mark(next.time);
    } finally {
      running.current = false;
      wait(false);
      if (pendingRefresh.current) {
        pendingRefresh.current = false;
        void refresh();
      }
    }
  }
  useEffect(() => {
    function change() {
      nav(getPage());
      menu(false);
      window.scrollTo(0, 0);
    }
    window.addEventListener("hashchange", change);
    const t = setInterval(() => tick(Date.now()), 1000);
    return () => {
      clearInterval(t);
      window.removeEventListener("hashchange", change);
    };
  }, []);
  useEffect(() => {
    if (paused) {
      prev.current = undefined;
      return;
    }
    refresh();
    const t = setInterval(refresh, delay * 1000);
    return () => clearInterval(t);
  }, [delay, paused]);
  const stale = !!s.time && clock - s.time > delay * 2000 + 7000;
  const m = reader(s.metrics),
    h = s.health.data,
    dep = h?.dependencies,
    point = history.at(-1);
  const healthy = nodes.filter((k) => dep?.[k]?.status === "healthy").length;
  const received = m("logs_received_total"),
    accepted = m("logs_accepted_total"),
    ok = m("batches_total", { result: "accepted" }),
    bad = m("batches_total", { result: "rejected" });
  const ratio =
    received && accepted != null ? fmt((100 * accepted) / received, "%") : "—";
  const pct = (q: number) => percentile(s.metrics, q) || "—";
  const chain = (chain: string) => {
    const v = m("chain_valid", { chain });
    return (
      <Badge
        text={v === 1 ? "Reported valid" : v === 0 ? "Invalid" : "Unknown"}
        color={v === 1 ? "green" : v === 0 ? "red" : "muted"}
      />
    );
  };
  const detail = s.integrity.data,
    ver = m("integrity_last_verification_timestamp"),
    open = m("integrity_incidents_open");
  const rejected = (
    <Panel title="Validation stages" icon={ShieldCheck}>
      <p>First failed check wins. Counts show rejected batches only.</p>
      {checks.map(([name, code, hint], i) => (
        <details key={name}>
          <summary title={hint}>
            <em>0{i + 1}</em>
            {name}
            <Info size={14} />
            <code>HTTP {code}</code>
            <b>{fmt(m("rejections_total", { cause: causes[i] }))}</b>
          </summary>
          <p>{hint}</p>
        </details>
      ))}
    </Panel>
  );
  const nodeKey = nodes[node],
    disk = s.storage.data?.nodes?.[nodeKey],
    state = node === 4 ? h?.status : dep?.[nodeKey]?.status;
  const topology = (
    <Panel
      title="Infrastructure topology"
      icon={Network}
      link={page === 0 ? 3 : undefined}
    >
      <Diagram s={s} select={pick} active={node} />
      <div className="detail">
        <b>{titles[node]}</b>
        <Badge text={cap(state)} color={tone(state)} />
        <span>
          {node === 4
            ? "Overall health"
            : fmt(dep?.[nodeKey]?.latency_ms, " ms") + " · probe"}
        </span>
        <small>/health</small>
      </div>
    </Panel>
  );
  const privacy = (
    <Panel icon={LockKeyhole} title="Privacy controls" link={5}>
      <Rows
        list={[
          ["Secrets redacted", fmt(m("secret_redactions_total"))],
          [
            "Forensic denials",
            fmt(m("forensic_access_total", { result: "denied" })),
          ],
          [
            "Completed erasures",
            fmt(m("privacy_erasure_total", { result: "success" })),
          ],
        ]}
      />
    </Panel>
  );
  const incidents = (
    <Panel
      icon={ShieldAlert}
      title="Recent incidents"
      link={page === 0 ? 4 : undefined}
    >
      <Rows
        list={[
          ["Open incidents", fmt(open)],
          ["Restorations", fmt(m("restorations_total"))],
        ]}
      />
      {Array.isArray(detail?.incidents) ? (
        detail.incidents.length ? (
          detail.incidents.slice(0, 12).map((r: any, i: number) => (
            <p key={i}>
              {Number.isFinite(Date.parse(r?.detected_at))
                ? new Date(r.detected_at).toLocaleString()
                : "Unknown time"}{" "}
              · {nodes.includes(r?.node) ? r.node : "Unknown node"} ·{" "}
              {["open", "restored", "failed"].includes(r?.status)
                ? r.status
                : "Unknown"}
            </p>
          ))
        ) : (
          <p>No matching records</p>
        )
      ) : (
        <p>Timeline · {s.integrity.error || "No incident details"}</p>
      )}
    </Panel>
  );
  const latency = (
    <Panel title="Ingestion latency" icon={Timer}>
      <Rows
        list={[
          ["p50", pct(0.5)],
          ["p95", pct(0.95)],
          ["p99 · target ≤ 50 ms", pct(0.99)],
          ["Observations", fmt(m("ingestion_seconds_count"))],
        ]}
      />
      <small>Histogram estimates since process start</small>
    </Panel>
  );
  const chart = <Chart history={history} />;
  const batches = (
    <Panel title="Batch outcomes" icon={Layers}>
      <Rows
        list={[
          ["Accepted batches", fmt(ok)],
          ["Rejected batches", fmt(bad)],
          ["Rejected batches/s", fmt(point?.rejected)],
          ["Event acceptance", ratio],
        ]}
      />
      <small>Totals since process start · rates between scrapes</small>
    </Panel>
  );
  const stats = (
    <Stats
      items={[
        [Inbox, "Events received", fmt(received), "Cumulative events"],
        [
          CheckCircle2,
          "Events accepted",
          fmt(accepted),
          ratio === "—" ? "No acceptance rate" : ratio + " acceptance",
          "green",
        ],
        [
          Activity,
          "Ingestion rate",
          fmt(point?.received),
          "Events per second",
          "violet",
        ],
        [
          Timer,
          "p99 latency",
          pct(0.99),
          m("ingestion_seconds_count") ? "Target ≤ 50 ms" : "No observations",
          "amber",
        ],
      ]}
    />
  );
  const warnings = [
    s.health.error && "Health · " + s.health.error,
    s.metricError && "Metrics · " + s.metricError,
    s.storage.error && "Storage details · " + s.storage.error,
    s.integrity.error && "Integrity details · " + s.integrity.error,
    ...nodes
      .filter((n) => dep?.[n] && dep[n].status !== "healthy")
      .map((n) => n.toUpperCase() + " · " + cap(dep[n].status)),
  ];
  const connection = !s.time
    ? "Connecting"
    : s.health.error && s.metricError
      ? "Disconnected"
      : s.health.error || s.metricError
        ? "Partial"
        : stale
          ? "Stale data"
          : paused
            ? "Paused"
            : "Connected";
  const grafana = new URL(location.origin);
  const [grafanaPort, setGrafanaPort] = useState("");
  useEffect(() => {
    fetch("/ui-config").then(r => r.json()).then(({grafana_port}) => {
      if (Number.isInteger(grafana_port) && grafana_port > 0 && grafana_port < 65536)
        setGrafanaPort(String(grafana_port));
    }).catch(() => setGrafanaPort(""));
  }, []);
  grafana.port = grafanaPort;
  return (
    <div
      className={"shell " + (fold ? "fold " : "") + (mobile ? "mobile" : "")}
    >
      {mobile && (
        <button
          className="shade"
          aria-label="Close menu"
          onClick={() => menu(false)}
        />
      )}
      <aside>
        <a className="brand" href="#overview" aria-label="Veritas home">
          <svg
            viewBox="0 0 42 44"
            fill="none"
            stroke="currentColor"
            strokeWidth="3.3"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <path d="M4 9L20 2 37 9 35 23 21 41 6 23Z M10 12L20 8 30 12 M11 18L21 31 31 17 M16 15L21 22 25 16" />
          </svg>
          <strong>VERITAS</strong>
        </a>
        <small className="tag">Prove without surveilling.</small>
        <nav>
          {pages.map((label, i) => {
            const Icon = icons[i];
            return (
              <React.Fragment key={label}>
                {[0, 2, 5].includes(i) && (
                  <h4>
                    {i === 0
                      ? "Overview"
                      : i === 2
                        ? "Infrastructure"
                        : "Investigation"}
                  </h4>
                )}
                <a
                  title={label}
                  aria-current={i === page ? "page" : undefined}
                  href={"#" + routes[i]}
                  onClick={() => menu(false)}
                >
                  <Icon size={18} />
                  <span>{label}</span>
                </a>
              </React.Fragment>
            );
          })}
        </nav>
        <div className="sidebottom">
          <a
            href={grafanaPort ? grafana.href : undefined}
            target="_blank"
            rel="noreferrer"
            title="Grafana"
          >
            <GitBranch size={17} />
            <span>Grafana</span>
            <ArrowUpRight size={15} />
          </a>
          <div className="team">
            <b>H</b>
            <span>
              HalluciNation<small>HK 2026 · Phase 1</small>
            </span>
          </div>
        </div>
      </aside>
      <main>
        <div className="top">
          <button
            aria-label="Toggle sidebar"
            onClick={() =>
              innerWidth <= 900 ? menu(!mobile) : collapse(!fold)
            }
          >
            <PanelLeft size={18} />
          </button>
          <span className="crumb">
            Operations <ChevronRight size={14} /> <b>{pages[page]}</b>
          </span>
          <span className="clock">
            <Clock size={15} />
            {time(clock)} local · {time(clock, true)} UTC
          </span>
          <Badge
            text={connection}
            color={
              connection === "Connected"
                ? "green"
                : connection === "Disconnected"
                  ? "red"
                  : "amber"
            }
          />
          <details className="resources">
            <summary aria-label="Developer resources">
              <Code2 size={19} />
            </summary>
            <div>
              {["docs", "openapi.json", "metrics", "health"].map((path) => (
                <a
                  key={path}
                  href={"/" + path}
                  target="_blank"
                  rel="noreferrer"
                >
                  /{path} ↗
                </a>
              ))}
            </div>
          </details>
          <button
            aria-label="Fullscreen"
            onClick={() =>
              document.fullscreenElement
                ? document.exitFullscreen()
                : document.documentElement.requestFullscreen()
            }
          >
            <Maximize size={17} />
          </button>
        </div>
        <article>
          <div className="title">
            <div>
              <h1>{pages[page]}</h1>
              <p>
                {
                  [
                    "Trust Infrastructure Operations Center",
                    "Session traffic and durable write latency",
                    "Validation order and rejection signals",
                    "Storage availability and replication",
                    "Archive verification and incident response",
                    "Authorized forensic membership checks",
                  ][page]
                }
              </p>
            </div>
            <div className="controls">
              <small>Last sync {success ? time(success) : "—"}</small>
              <select
                aria-label="Refresh interval"
                value={delay}
                onChange={(e) => interval(+e.target.value)}
              >
                {[2, 5, 10, 30, 60].map((n) => (
                  <option value={n} key={n}>
                    {n}s
                  </option>
                ))}
              </select>
              <button
                aria-label={paused ? "Resume" : "Pause"}
                title={paused ? "Resume" : "Pause"}
                onClick={() => pause(!paused)}
              >
                {paused ? <Play size={16} /> : <Pause size={16} />}
              </button>
              <button
                disabled={busy}
                aria-label="Refresh now"
                onClick={refresh}
              >
                <RefreshCw size={16} />
              </button>
            </div>
          </div>
          <Missions page={page} refresh={afterDemo} />
          <Mission2 visible={page <= 2} refresh={afterDemo} />
          {(paused || stale) && (
            <div className="warning">
              {paused ? "Live updates paused. " : ""}
              {stale ? "Stale data. " : ""}Showing the last snapshot.
            </div>
          )}
          {(s.health.error || s.metricError) && (
            <div className="warning">
              {warnings.filter(Boolean).slice(0, 2).join(" · ")}
            </div>
          )}
          {page === 0 &&
            !s.health.error &&
            !s.metricError &&
            (s.storage.error ||
              s.integrity.error ||
              h?.status === "degraded" ||
              h?.status === "unhealthy") && (
              <div className="note">
                <AlertTriangle size={15} />
                <span>
                  {warnings.filter(Boolean).join("   /   ")}. Check the affected
                  service.
                </span>
              </div>
            )}
          {page === 0 && (
            <>
              {stats}
              <div className="split">
                {topology}
                <Panel title="Security state" icon={Shield} link={2}>
                  <Rows
                    list={[
                      [
                        "Backend health",
                        <Badge text={cap(h?.status)} color={tone(h?.status)} />,
                      ],
                      ["Storage available", dep ? healthy + " / 4" : "—"],
                      ["PoW difficulty", fmt(m("pow_difficulty"), " bits")],
                      [
                        "Replication backlog",
                        fmt(m("replication_pending_objects"), " objects"),
                      ],
                      ["Custody chain", chain("custody")],
                      ["Audit chain", chain("audit")],
                    ]}
                  />
                </Panel>
              </div>
              <div className="split">
                {chart}
                {batches}
              </div>
              <Flow />
              <div className="thirds">
                {latency}
                {privacy}
                {incidents}
              </div>
              <Panel title="Operational notes" icon={AlertTriangle}>
                {warnings.map((x, i) => x && <p key={i}>{x}</p>)}
                <p>
                  Some counters can initialize at zero before a feature is
                  implemented. A zero alone cannot confirm an operation ran.
                </p>
              </Panel>
            </>
          )}
          {page === 1 && (
            <>
              {stats}
              <div className="split">
                {chart}
                {latency}
              </div>
              <div className="split">
                {rejected}
                <div className="stack">
                  {batches}
                  <Panel title="Normal load target" icon={Activity}>
                    <Rows
                      list={[
                        ["Objective", "15,000 events/s"],
                        ["Received", fmt(point?.received, " events/s")],
                        ["Accepted", fmt(point?.accepted, " events/s")],
                        [
                          "Received vs target",
                          point?.received != null
                            ? fmt(point.received / 150, "%")
                            : "—",
                        ],
                      ]}
                    />
                  </Panel>
                </div>
              </div>
            </>
          )}
          {page === 2 && (
            <div className="split">
              {rejected}
              <Panel title="DDoS protection" icon={Shield}>
                <Rows
                  list={[
                    ["Rolling second", fmt(m("pow_window_events"), " events")],
                    ["Enforced difficulty", fmt(m("pow_difficulty"), " bits")],
                    [
                      "Valid work",
                      fmt(m("pow_validations_total", { result: "accepted" })),
                    ],
                    [
                      "Invalid work",
                      fmt(m("pow_validations_total", { result: "rejected" })),
                    ],
                  ]}
                />
                <p>
                  Up to 20,000 events in one second requires 6 bits. Above that
                  threshold the server requires 8 bits.
                </p>
                <p>
                  One cheap hash check can reject invalid work before the server
                  processes hundreds of events and verifies a signature.
                </p>
              </Panel>
            </div>
          )}
          {page === 3 && (
            <>
              <div className="split">
                {topology}
                <Panel
                  title={titles[node] + " · " + names[node]}
                  icon={symbols[node]}
                >
                  <Rows
                    list={[
                      ["Availability", cap(state)],
                      ["Required policy", policy[node] || "API gateway"],
                      ...((node > 0 && node < 4
                        ? [
                            ["Objects", fmt(disk?.object_count)],
                            ["Bytes", fmt(disk?.size_bytes)],
                            [
                              "Archive availability",
                              disk?.healthy === true
                                ? "Available"
                                : disk?.healthy === false
                                  ? "Unavailable"
                                  : "Unknown",
                            ],
                            [
                              "Observed retention",
                              fmt(disk?.retention_days, " days"),
                            ],
                            [
                              "Observed lock",
                              disk?.object_lock_mode ??
                                (disk?.object_lock_mode === null
                                  ? "None"
                                  : "Unknown"),
                            ],
                            [
                              "Retention until",
                              typeof disk?.retention_until === "string"
                                ? disk.retention_until
                                : "Unknown",
                            ],
                            [
                              "Replication lag",
                              fmt(
                                disk?.replication_lag_seconds ??
                                  m("replication_lag_seconds", {
                                    node: nodeKey,
                                  }),
                                " s",
                              ),
                            ],
                            [
                              "Pending",
                              fmt(
                                m("replication_pending_objects", {
                                  node: nodeKey,
                                }),
                              ),
                            ],
                            [
                              "Writes OK / failed",
                              fmt(
                                m("replication_writes_total", {
                                  node: nodeKey,
                                  result: "ok",
                                }),
                              ) +
                                " / " +
                                fmt(
                                  m("replication_writes_total", {
                                    node: nodeKey,
                                    result: "failed",
                                  }),
                                ),
                            ],
                          ]
                        : []) as [string, string][]),
                    ]}
                  />
                  <p>
                    Storage details · {s.storage.error || " /storage/status"}
                  </p>
                </Panel>
              </div>
              <Panel title="Archive replication" icon={Layers}>
                <div className="thirds">
                  {nodes.slice(1).map((n, i) => (
                    <div key={n}>
                      <button className="link" onClick={() => pick(i + 1)}>
                        {n.toUpperCase()} · {cap(dep?.[n]?.status)} ↗
                      </button>
                      <small>{policy[i + 1]}</small>
                      <Rows
                        list={[
                          [
                            "Lag",
                            fmt(
                              s.storage.data?.nodes?.[n]
                                ?.replication_lag_seconds ??
                                m("replication_lag_seconds", { node: n }),
                              " s",
                            ),
                          ],
                          [
                            "Pending",
                            fmt(m("replication_pending_objects", { node: n })),
                          ],
                          [
                            "Writes OK",
                            fmt(
                              m("replication_writes_total", {
                                node: n,
                                result: "ok",
                              }),
                            ),
                          ],
                          [
                            "Writes failed",
                            fmt(
                              m("replication_writes_total", {
                                node: n,
                                result: "failed",
                              }),
                            ),
                          ],
                        ]}
                      />
                    </div>
                  ))}
                </div>
                <p>
                  N2 · {cap(dep?.n2?.status)}. Gateway · {cap(h?.status)}.{" "}
                  {point?.accepted
                    ? "Observed acceptance · " +
                      fmt(point.accepted, " events/s")
                    : "Insufficient evidence of ongoing acceptance."}{" "}
                  Recovery progress ·{" "}
                  {fmt(s.storage.data?.nodes?.n2?.recovery_percent, "%")}
                </p>
              </Panel>
            </>
          )}
          {page === 4 && (
            <>
              <Stats
                items={[
                  [
                    Clock,
                    "Verification age",
                    ver ? fmt(Math.floor(clock / 1000 - ver), " s") : "—",
                    ver
                      ? new Date(ver * 1000).toLocaleString()
                      : "No verification timestamp",
                  ],
                  [
                    ScanLine,
                    "Objects verified",
                    fmt(m("integrity_objects_verified_total")),
                    "Cumulative",
                  ],
                  [
                    ShieldAlert,
                    "Incidents detected",
                    fmt(m("integrity_incidents_total")),
                    "Cumulative",
                    "amber",
                  ],
                  [
                    Timer,
                    "Scan duration",
                    percentile(
                      s.metrics,
                      0.5,
                      "integrity_verification_duration_seconds",
                    ) || "—",
                    "Median estimate",
                  ],
                ]}
              />
              <div className="half">
                {incidents}
                <Panel icon={GitBranch} title="Integrity checks">
                  <Rows
                    list={[
                      ["Custody chain", chain("custody")],
                      ["Audit chain", chain("audit")],
                      ["Closed incidents", fmt(detail?.restorations_total)],
                      ["Detection objective", "< 15 s"],
                      ["N2 catch-up objective", "< 2 min"],
                    ]}
                  />
                </Panel>
              </div>
              <Flow recovery />
            </>
          )}
          {page === 5 && <Evidence />}
          <footer>
            VERITAS &nbsp; / &nbsp; HK 2026{" "}
            <span>
              — unavailable · counters since API start · initial zeros may be
              idle defaults
            </span>
          </footer>
        </article>
      </main>
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
