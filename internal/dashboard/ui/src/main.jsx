import React, { useCallback, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";

// The address is "#<token>", optionally followed by "&why=<server>" to open
// the explanation for one server.
const fragment = window.location.hash.slice(1).split("&");
const token = fragment[0];
const initialWhy = new URLSearchParams(fragment.slice(1).join("&")).get("why");

async function ask(name, params = {}) {
  const query = new URLSearchParams(params).toString();
  const response = await fetch(`api/${name}${query ? "?" + query : ""}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!response.ok) throw new Error(await response.text());
  const answer = await response.json();
  if (!answer.ok) throw new Error(answer.error);
  return answer.data;
}

function useData(name, params, every = 5000) {
  const [state, setState] = useState({ data: null, error: null, at: null });
  const key = JSON.stringify(params);
  useEffect(() => {
    let live = true;
    const load = () =>
      ask(name, JSON.parse(key)).then(
        (data) => live && setState({ data, error: null, at: new Date() }),
        (e) => live && setState((s) => ({ ...s, error: e.message }))
      );
    load();
    const timer = setInterval(load, every);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [name, key, every]);
  return state;
}

// ---- small helpers -------------------------------------------------------

const number = (n) => (n || 0).toLocaleString();
const share = (part, whole) => (whole ? (100 * part) / whole : 0);
// A share is shown to the nearest whole number from ten per cent up, and to a
// tenth below. A share that is not complete is never shown as 100%, nor one
// that is not nil as 0%, because both would hide the connections that are left.
const percent = (p) => {
  if (p > 0 && p < 0.1) return "<0.1%";
  if (p >= 99.5 && p < 100) return `${Math.floor(p * 10) / 10}%`;
  return `${p === 0 || p >= 10 ? Math.round(p) : p.toFixed(1)}%`;
};

// A program is shown by its file name. The whole path is in the tooltip.
function fileName(path) {
  if (!path) return "unknown";
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

function duration(ms) {
  const minutes = Math.max(1, Math.round(ms / 60000));
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours} h ${minutes % 60} min`;
  return `${Math.round(hours / 24)} days`;
}

function clock(date) {
  const when = new Date(date);
  const today = new Date();
  return when.toDateString() === today.toDateString() ? when.toLocaleTimeString() : when.toLocaleString();
}

const periods = { "1h": "hour", "24h": "24 hours", "7d": "7 days", "30d": "30 days" };

// A mark beside the colour, so that the meaning does not depend on seeing it.
const marks = { good: "✓", warn: "▲", bad: "✕" };

function Mark({ tone, children }) {
  return (
    <span className={tone}>
      {marks[tone] && <i aria-hidden="true">{marks[tone]} </i>}
      {children}
    </span>
  );
}

const postures = {
  PQC_NEGOTIATED: ["Post-quantum", "good"],
  PQC_OFFERED: ["Post-quantum offered; reply not recorded", "good"],
  PQC_OFFERED_SERVER_CLASSICAL: ["Server selected a classical group", "warn"],
  CLIENT_CLASSICAL_ONLY: ["Classical only; post-quantum not offered", "warn"],
  LEGACY_WEAK_TLS: ["Weak TLS", "bad"],
  PLAINTEXT: ["Plaintext", "bad"],
  UNKNOWN: ["Unknown", ""],
};

function Posture({ value }) {
  const [label, tone] = postures[value] || [value || "Unknown", ""];
  return <Mark tone={tone}>{label}</Mark>;
}

const severities = { info: "", low: "", medium: "warn", high: "warn", critical: "bad" };

function Program({ path }) {
  return <span title={path || ""}>{fileName(path)}</span>;
}

function Table({ columns, rows, empty }) {
  if (!rows || rows.length === 0) return <p className="note">{empty}</p>;
  const cls = (c) => [c.num ? "num" : "", c.kind || ""].join(" ").trim();
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.title} className={cls(c)} title={c.hint}>{c.title}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              {columns.map((c) => (
                <td key={c.title} className={cls(c)} title={c.tip ? c.tip(row) : undefined}>{c.cell(row)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ---- notes above every tab -----------------------------------------------

function Notes({ status, summary, since }) {
  const notes = [];
  if (status.error) {
    notes.push(
      <p key="down" className="banner bad" role="alert">
        The daemon is unreachable ({status.error}).{" "}
        {status.at ? `The figures shown were last received at ${status.at.toLocaleTimeString()}.` : "No figures have been received."}
      </p>
    );
  }
  const period = summary.data && summary.data.window;
  if (period && period.covered_from) {
    const start = new Date(period.start).getTime();
    const from = new Date(period.covered_from).getTime();
    if (from - start > 60000) {
      notes.push(
        <p key="history" className="banner">
          The selected period is the last {periods[since] || since}. The daemon&apos;s history begins at{" "}
          {clock(period.covered_from)}, so the figures cover {duration(new Date(period.end).getTime() - from)}.
        </p>
      );
    }
  }
  if (period && period.gaps && period.gaps.length > 0) {
    notes.push(
      <p key="gaps" className="banner">
        The daemon was not running for {period.gaps.length === 1 ? "part" : `${period.gaps.length} parts`} of this
        period. The figures exclude those times.
      </p>
    );
  }
  if (status.data && status.data.mode === "audit") {
    notes.push(
      <p key="audit" className="banner">
        Audit mode: connections are recorded, and none is refused.
      </p>
    );
  }
  return <>{notes}</>;
}

// ---- overview ------------------------------------------------------------

const buckets = [
  ["pqc_flows", "Post-quantum", "good", "The negotiated key exchange was post-quantum, for example X25519MLKEM768."],
  [
    "pqc_offered_server_classical_flows",
    "Post-quantum offered; server selected classical",
    "warn",
    "The program offered a post-quantum group, and the server selected a classical group.",
  ],
  [
    "pqc_offers_without_an_answer",
    "Post-quantum offered; no server reply recorded",
    "muted",
    "The program offered a post-quantum group, and no reply from the server was recorded.",
  ],
  ["classical_only_flows", "Classical only", "classical", "The program did not offer a post-quantum group."],
];

const handled = [
  ["flows_allowed", "Allowed", "Connections permitted. In audit mode, all connections are permitted."],
  ["flows_blocked", "Refused", "Connections refused by policy."],
  ["flows_shed", "Passed without inspection", "Connections permitted without inspection because the daemon could not keep pace with the load."],
];

const health = [
  ["pinned_endpoints", "Pinned endpoints", "Servers that have previously negotiated post-quantum key exchange. A later classical answer from one of them is reported as a downgrade."],
  ["parse_errors", "Unparsed handshakes", "Handshakes the parser could not read, counted since the daemon started."],
  ["events_dropped", "Events not recorded", "Events the log could not store, counted since the daemon started."],
  ["flows_untracked", "Untracked connections", "Connections that arrived while the connection table was full, counted since the daemon started."],
];

function Card({ value, label, hint, tone, of }) {
  return (
    <div className={`card ${tone || ""}`} title={hint}>
      <b>{number(value)}</b>
      <span>{label}</span>
      {of ? <small>{percent(share(value, of))}</small> : null}
      {hint ? <em>{hint}</em> : null}
    </div>
  );
}

const coverageLabels = {
  platform: "Platform",
  surface: "What is covered",
  interception_complete: "Interception complete",
  attribution_complete: "Programs identified",
  sees_handshake: "Reads the handshake",
  sees_traffic: "Reads the traffic",
  counts_connections_without_handshake: "Counts connections with no handshake",
  not_covered: "Not covered",
  notes: "Notes",
};

// The figures are on the cards, and the period is in the note above the page.
const coverageSkipped = new Set([
  "window", "flows_seen", "flows_allowed", "flows_blocked", "flows_shed", "events_dropped", "parse_errors",
  "interception_reason", "attribution_reason",
]);

// Only these say something is wrong when they are "No". The others describe
// what the product does and does not look at.
const coverageMustBeYes = new Set(["interception_complete", "attribution_complete"]);

// The daemon's coverage statements are lower-case fragments. They are shown
// as sentences.
function sentence(text) {
  if (!text) return text;
  const s = text.charAt(0).toUpperCase() + text.slice(1);
  return /[.!?]$/.test(s) ? s : s + ".";
}

function CoverageValue({ name, value, reason }) {
  if (typeof value === "boolean") {
    const tone = coverageMustBeYes.has(name) ? (value ? "good" : "warn") : "";
    return (
      <>
        <Mark tone={tone}>{value ? "Yes" : "No"}</Mark>
        {!value && reason ? <span className="note"> {reason}</span> : null}
      </>
    );
  }
  if (Array.isArray(value)) {
    return (
      <ul>
        {value.map((v, i) => (
          <li key={i}>{sentence(String(v))}</li>
        ))}
      </ul>
    );
  }
  if (typeof value === "number") return number(value);
  // The platform is a name, such as windows/amd64, and not a statement.
  return name === "platform" ? String(value) : sentence(String(value));
}

function Overview({ summary, go }) {
  const fresh = useData("new", { since: summary.since }, 15000);
  const { data, error } = summary;
  if (error && !data) return <p className="error">{error}</p>;
  if (!data) return <p className="note">Loading.</p>;

  const total = buckets.reduce((sum, [key]) => sum + (data[key] || 0), 0);
  const pqc = data.pqc_flows || 0;
  const block = data.coverage || {};
  const known = Object.keys(coverageLabels).filter((k) => k in block);
  const others = Object.keys(block).filter((k) => !(k in coverageLabels) && !coverageSkipped.has(k));
  const coverage = [...known, ...others].map((k) => [k, block[k]]);

  return (
    <>
      {total === 0 ? (
        <h2 className="headline">No connections have been recorded in this period.</h2>
      ) : (
        <>
          <h2 className="headline">
            <b>{percent(share(pqc, total))}</b> of {number(total)} connections negotiated a post-quantum key exchange
          </h2>
          <div className="bar" role="img" aria-label={buckets.map(([k, l]) => `${l}: ${number(data[k])}`).join(", ")}>
            {buckets.map(([key, , tone]) => (
              <span key={key} className={`seg ${tone}`} style={{ flexGrow: data[key] || 0 }} />
            ))}
          </div>
        </>
      )}
      <div className="cards">
        {buckets.map(([key, label, tone, hint]) => (
          <Card key={key} value={data[key]} label={label} hint={hint} tone={tone} of={total} />
        ))}
      </div>

      <h3>Disposition of connections</h3>
      <div className="cards small">
        <Card
          value={(data.flows_seen || 0) - (data.flows_shed || 0)}
          label="Inspected"
          hint="Connections that were inspected and received a verdict. The rest passed without inspection."
          of={data.flows_seen}
        />
        {handled.map(([key, label, hint]) => (
          <Card key={key} value={data[key]} label={label} hint={hint} />
        ))}
      </div>

      <h3>Daemon operating status</h3>
      <div className="cards small">
        {health.map(([key, label, hint]) => (
          <Card key={key} value={data[key]} label={label} hint={hint} />
        ))}
      </div>

      {(data.top_programs || []).length > 0 && (
        <>
          <h2>Programs with the highest number of classical connections</h2>
          <Table
            empty=""
            rows={data.top_programs}
            columns={[
              {
                title: "Program",
                kind: "path",
                cell: (r) => (
                  <button className="link" onClick={() => go("Events", { search: fileName(r.process) })}>
                    {fileName(r.process)}
                  </button>
                ),
                tip: (r) => r.process,
              },
              { title: "Connections", num: true, cell: (r) => number(r.flows) },
              { title: "Not post-quantum", num: true, cell: (r) => number(r.classical_flows) },
              { title: "Share", num: true, cell: (r) => percent(share(r.classical_flows, r.flows)) },
            ]}
          />
        </>
      )}

      <h2>Newly observed program and server pairs</h2>
      <Table
        empty="No new pairs have been observed. Pairs seen during the learning period (7 days by default, set by first_seen_learning) are treated as established, so this list is populated after that period ends."
        rows={fresh.data}
        columns={[
          { title: "First seen", cell: (r) => clock(r.first_seen) },
          { title: "Server", kind: "wrap", cell: (r) => r.destination },
          { title: "Program", kind: "path", cell: (r) => <Program path={r.process} /> },
        ]}
      />

      <h2>Coverage</h2>
      <p className="note">The scope of what the daemon observes on this host, and what falls outside it.</p>
      <div className="why">
        <dl>
          {coverage.map(([k, v]) => (
            <React.Fragment key={k}>
              <dt>{coverageLabels[k] || k.replace(/_/g, " ")}</dt>
              <dd>
                <CoverageValue name={k} value={v} reason={coverageMustBeYes.has(k) ? block[k.replace("_complete", "_reason")] : undefined} />
              </dd>
            </React.Fragment>
          ))}
        </dl>
      </div>
    </>
  );
}

// ---- programs and destinations -------------------------------------------

// mergeByName puts the copies of one program together: the same file in
// another folder, another version, or a temporary copy.
function mergeByName(rows) {
  const merged = new Map();
  for (const r of rows || []) {
    const name = fileName(r.key);
    let m = merged.get(name);
    if (!m) {
      m = { key: name, paths: [], flows: 0, blocked: 0, pqc: 0, names: new Set(), more: false, claimed: 0 };
      merged.set(name, m);
    }
    m.paths.push(r.key);
    m.flows += r.flows;
    m.blocked += r.blocked;
    m.pqc += r.pqc;
    for (const n of (r.snis || "").split(", ")) if (n && n !== "...") m.names.add(n);
    if ((r.names || 0) > 5 || (r.snis || "").endsWith("...")) m.more = true;
    m.claimed = merged.size && m.paths.length === 1 ? r.names || 0 : 0;
  }
  return [...merged.values()]
    .map((m) => {
      const names = [...m.names].sort();
      // One row says how many names it had. Several rows may share names, so
      // for them only the names that were listed are counted.
      const total = m.claimed > names.length ? m.claimed : names.length;
      return { ...m, list: names.slice(0, 8), hidden: Math.max(0, total - Math.min(names.length, 8)), more: m.more && total <= names.length };
    })
    .sort((a, b) => b.flows - a.flows);
}

function Grouped({ since, go }) {
  const [by, setBy] = useState("process");
  const [apart, setApart] = useState(false);
  const { data, error } = useData("report", { since, group_by: by });
  const rows = useMemo(() => {
    if (!data) return [];
    if (by === "process" && !apart) return mergeByName(data);
    return data.map((r) => {
      const named = (by === "process" ? r.snis : r.processes) || "";
      const list = named.split(", ").filter((n) => n && n !== "...");
      return {
        ...r,
        paths: [r.key],
        list: by === "process" ? list : list.map(fileName),
        hidden: Math.max(0, (r.names || list.length) - list.length),
        more: named.endsWith("..."),
      };
    });
  }, [data, by, apart]);
  const total = rows.reduce((sum, r) => sum + r.flows, 0);
  const anyRefused = rows.some((r) => r.blocked > 0);
  const keyTitle = { process: "Program", sni: "Server", transport: "Transport" }[by];
  const listTitle = by === "process" ? "Servers" : by === "sni" ? "Programs" : "";

  const columns = [
    {
      title: keyTitle,
      kind: by === "sni" ? "wrap" : "path",
      cell: (r) =>
        by === "transport" ? (
          r.key
        ) : (
          <button className="link" onClick={() => go("Events", { search: by === "process" ? fileName(r.key) : r.key })}>
            {by === "process" ? fileName(r.key) : r.key}
          </button>
        ),
      tip: (r) => (by === "process" ? r.paths.slice(0, 6).join("\n") : r.key),
    },
    { title: "Connections", num: true, cell: (r) => number(r.flows), hint: "Handshakes seen in this period" },
    {
      title: "Post-quantum",
      num: true,
      cell: (r) => (
        <span className="meter" title={`${number(r.pqc)} of ${number(r.flows)}`}>
          <span className="meter-bar">
            <span style={{ width: `${share(r.pqc, r.flows)}%` }} />
          </span>
          <span className="meter-text">{number(r.pqc)} ({percent(share(r.pqc, r.flows))})</span>
        </span>
      ),
    },
    { title: "Not post-quantum", num: true, cell: (r) => number(r.flows - r.pqc) },
  ];
  if (anyRefused) columns.push({ title: "Refused", num: true, cell: (r) => number(r.blocked) });
  if (listTitle) {
    columns.push({
      title: listTitle,
      kind: "wrap",
      cell: (r) => r.list.join(", ") + (r.hidden > 0 ? ` and ${r.hidden} more` : r.more ? " and more" : ""),
    });
  }

  return (
    <>
      <div className="filters">
        <label>
          Group by{" "}
          <select value={by} onChange={(e) => setBy(e.target.value)}>
            <option value="process">program</option>
            <option value="sni">server</option>
            <option value="transport">transport</option>
          </select>
        </label>
        {by === "process" && (
          <label>
            <input type="checkbox" checked={apart} onChange={(e) => setApart(e.target.checked)} /> Treat copies in
            different folders as separate programs
          </label>
        )}
        {total > 0 && <span className="note">{number(total)} connections</span>}
      </div>
      {error && <p className="error">{error}</p>}
      <Table empty="No connections in this period." rows={rows} columns={columns} />
    </>
  );
}

// ---- events --------------------------------------------------------------

const results = { accept: "Allowed", mark: "Allowed", drop: "Refused" };

const reasons = {
  "not a server hello": "The reply was not a readable TLS handshake",
};

// A handshake is two events: the program's hello and the server's reply. They
// are shown as one connection.
function connectionsFrom(events) {
  const open = new Map();
  const out = [];
  const overlay = (a, b) => {
    const merged = { ...a };
    for (const [k, v] of Object.entries(b)) {
      if (v === "" || v == null || (Array.isArray(v) && v.length === 0)) continue;
      merged[k] = v;
    }
    merged.time = a.time;
    merged.rules = [...new Set([...(a.rules || []), ...(b.rules || [])])];
    return merged;
  };
  for (const e of events) {
    if (!(e.src_ip || e.dst_ip)) continue;
    const outbound = e.direction !== "inbound";
    const local = outbound ? `${e.src_ip}:${e.src_port}` : `${e.dst_ip}:${e.dst_port}`;
    const remote = outbound ? `${e.dst_ip}:${e.dst_port}` : `${e.src_ip}:${e.src_port}`;
    const key = `${e.transport || "tcp"}|${local}|${remote}`;
    const when = new Date(e.time).getTime();
    const entry = open.get(key);
    if (entry && entry.count === 1 && when - entry.last < 60000) {
      out[entry.index] = overlay(out[entry.index], e);
      entry.count = 2;
      entry.last = when;
      continue;
    }
    open.set(key, { index: out.length, count: 1, last: when });
    out.push({ ...e });
  }
  return out;
}

const shown = 500;

function Events({ since, focus }) {
  const [blocked, setBlocked] = useState(false);
  const [host, setHost] = useState(initialWhy);
  const [kind, setKind] = useState("");
  const [search, setSearch] = useState((focus && focus.search) || "");
  const { data, error } = useData("events", { since, blocked }, 3000);
  const peer = (e) => e.sni || (e.direction === "inbound" ? e.src_ip : e.dst_ip);
  const all = useMemo(() => connectionsFrom((data && data.events) || []), [data]);
  const wanted = search.trim().toLowerCase();
  const matching = all.filter(
    (e) =>
      (!kind || e.posture === kind) &&
      (!wanted || [peer(e), e.process].join(" ").toLowerCase().includes(wanted))
  );
  const rows = matching.slice(-shown).reverse();
  return (
    <>
      {host && <Why host={host} close={() => setHost(null)} />}
      <div className="filters">
        <input
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search program or server"
          aria-label="Search program or server"
        />
        <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Result">
          <option value="">All results</option>
          {Object.entries(postures).map(([value, [label]]) => (
            <option key={value} value={value}>{label}</option>
          ))}
        </select>
        <label>
          <input type="checkbox" checked={blocked} onChange={(e) => setBlocked(e.target.checked)} /> Refused only
        </label>
        {(search || kind) && (
          <button className="link" onClick={() => { setSearch(""); setKind(""); }}>Clear filters</button>
        )}
      </div>
      {error && <p className="error">{error}</p>}
      {matching.length > shown && (
        <p className="note">Showing the most recent {shown} of {number(matching.length)} connections in this period.</p>
      )}
      <Table
        empty={all.length > 0 ? "No connection matches the search." : "No events in this period."}
        rows={rows}
        columns={[
          { title: "Time", cell: (e) => clock(e.time), tip: (e) => new Date(e.time).toLocaleString() },
          {
            title: "Result",
            cell: (e) => (e.verdict === "drop" ? <Mark tone="bad">Refused</Mark> : results[e.verdict] || e.verdict),
          },
          {
            title: "Server",
            cell: (e) => <button className="link" onClick={() => setHost(peer(e))}>{peer(e)}</button>,
          },
          { title: "Posture", cell: (e) => <Posture value={e.posture} /> },
          { title: "Program", kind: "path", cell: (e) => <Program path={e.process} />, tip: (e) => e.process },
          { title: "Protocol", cell: (e) => e.protocol || e.transport || "tcp" },
          { title: "Reason", kind: "wrap", cell: (e) => reasons[e.reason] || e.reason || "" },
        ]}
      />
    </>
  );
}

function Why({ host, close }) {
  const { data, error } = useData("why", { host }, 30000);
  return (
    <div className="why">
      <strong>{host}</strong> <button className="link" onClick={close}>close</button>
      {error && <p className="error">{error}</p>}
      {data && (
        <dl>
          <dt>Result</dt>
          <dd className={data.verdict === "drop" ? "bad" : "good"}>{data.verdict === "drop" ? "Refused" : "Allowed"}</dd>
          <dt>Program</dt>
          <dd>{(data.client || data.server || {}).process || "unknown"}</dd>
          {data.offered && (<><dt>Offered</dt><dd>{data.offered.join(", ")}</dd></>)}
          {data.answered && (<><dt>Answered</dt><dd>{data.answered}</dd></>)}
          {data.reason && (<><dt>Reason</dt><dd>{data.reason}</dd></>)}
          {(data.rules || []).map((r) => (<React.Fragment key={r}><dt>Rule</dt><dd>{r}</dd></React.Fragment>))}
          {(data.pins || []).map((p, i) => (<React.Fragment key={i}><dt>Pinned</dt><dd>{JSON.stringify(p)}</dd></React.Fragment>))}
        </dl>
      )}
    </div>
  );
}

// ---- rules ---------------------------------------------------------------

function Rules({ since }) {
  const { data, error } = useData("rules", { since }, 30000);
  if (error && !data) return <p className="error">{error}</p>;
  const rows = [...(data || [])].sort((a, b) => a.id - b.id);
  return (
    <>
      <Table
        empty="The daemon is running without a rule set."
        rows={rows}
        columns={[
          { title: "Rule", cell: (r) => r.id },
          { title: "Severity", cell: (r) => <Mark tone={severities[r.severity] || ""}>{r.severity}</Mark> },
          { title: "Description", kind: "wrap", cell: (r) => r.description + (r.off ? " (turned off)" : "") },
          {
            title: "Matched",
            num: true,
            hint: "How many times the rule matched in the selected period",
            cell: (r) => (r.matched == null ? "" : number(r.matched)),
          },
        ]}
      />
      {rows.length > 0 && (
        <p className="note">
          A pinned server is one that has previously negotiated post-quantum key exchange. Rules 100150 and 100160
          report a pinned server that later answers classically, or a program that stops offering post-quantum to it.
        </p>
      )}
    </>
  );
}

// ---- bill of materials ---------------------------------------------------

// A handshake whose reply carried no key share was either TLS 1.2, whose key
// exchange the daemon does not read, or a resumed TLS 1.3 session.
function groupName(group, version) {
  if (group === "0x0000") {
    if (version === "TLS1.2") return "TLS 1.2 (key exchange not read)";
    if (version === "TLS1.3") return "Resumed session (no key share)";
    return "No key share (TLS 1.2 or resumed)";
  }
  return group || "Not recorded";
}

// The daemon writes 0x0000 where it read nothing, and TLS1.3 without a space.
const readable = (value) => (!value || value === "0x0000" ? "" : value);
const tlsName = (version) => readable(version).replace(/^TLS(\d)/, "TLS $1");

function toAsset(component) {
  const props = Object.fromEntries((component.properties || []).map((p) => [p.name, p.value]));
  const crypto = component.cryptoProperties || {};
  const protocol = crypto.protocolProperties || {};
  return {
    group: (crypto.algorithmProperties || {}).parameterSetIdentifier || "",
    flows: Number(props["pqc-netgate:flows"]) || 0,
    program: props["pqc-netgate:local"],
    server: props["pqc-netgate:remote"],
    posture: props["pqc-netgate:posture"],
    transport: props["pqc-netgate:transport"],
    version: protocol.version,
    cipher: ((protocol.cipherSuites || [])[0] || {}).name,
  };
}

function Cbom({ status }) {
  const { data, error } = useData("cbom", {}, 30000);
  // The same program from two folders shows once, because only its name is shown.
  const assets = useMemo(() => {
    const merged = new Map();
    for (const a of ((data && data.components) || []).map(toAsset)) {
      const key = [a.group, a.posture, fileName(a.program), a.server, a.version, a.transport, a.cipher].join("|");
      const kept = merged.get(key);
      if (kept) kept.flows += a.flows;
      else merged.set(key, { ...a });
    }
    return [...merged.values()].sort((a, b) => b.flows - a.flows);
  }, [data]);
  const totals = useMemo(() => {
    const byGroup = new Map();
    for (const a of assets) byGroup.set(a.group, (byGroup.get(a.group) || 0) + a.flows);
    return [...byGroup.entries()].sort((a, b) => b[1] - a[1]);
  }, [assets]);
  const all = totals.reduce((sum, [, n]) => sum + n, 0);

  const download = async () => {
    const document_ = await ask("cbom");
    const url = URL.createObjectURL(new Blob([JSON.stringify(document_, null, 2)], { type: "application/json" }));
    // The host and the date are in the name, so that a second download does not
    // replace the first and the date can be read from the file.
    const host = ((status && status.data && status.data.host) || "").replace(/[^a-z0-9._-]+/gi, "-");
    const day = new Date().toLocaleDateString("en-CA");
    const name = ["pqc-netgate-cbom", host, day].filter(Boolean).join("-") + ".json";
    const link = Object.assign(document.createElement("a"), { href: url, download: name });
    link.click();
    URL.revokeObjectURL(url);
  };

  if (error && !data) return <p className="error">{error}</p>;
  return (
    <>
      <div className="filters">
        <button className="solid" onClick={download} disabled={!data}>Download CycloneDX JSON</button>
        <span className="note">
          The document covers all connections recorded since the daemon started. It lists program paths and server
          names, so it should be stored with the same care as a log file.
        </span>
      </div>
      {totals.length > 0 && (
        <div className="chips">
          {totals.slice(0, 8).map(([group, n]) => (
            <span key={group} className="chip">
              {groupName(group)} <b>{number(n)}</b> <small>{percent(share(n, all))}</small>
            </span>
          ))}
        </div>
      )}
      <Table
        empty="No key exchange has been recorded yet."
        rows={assets}
        columns={[
          { title: "Key exchange", kind: "wrap", cell: (a) => groupName(a.group, a.version), tip: (a) => a.group },
          { title: "Posture", cell: (a) => <Posture value={a.posture} /> },
          { title: "Connections", num: true, cell: (a) => number(a.flows) },
          { title: "Program", kind: "path", cell: (a) => <Program path={a.program} />, tip: (a) => a.program },
          { title: "Server", kind: "wrap", cell: (a) => a.server || "No server name" },
          { title: "TLS", cell: (a) => tlsName(a.version) },
          { title: "Transport", cell: (a) => a.transport || "" },
          { title: "Cipher suite", cell: (a) => readable(a.cipher) },
        ]}
      />
    </>
  );
}

// ---- the page ------------------------------------------------------------

const tabs = {
  Overview,
  "Programs and destinations": Grouped,
  Events,
  Rules,
  "Bill of materials": Cbom,
};

function App() {
  const [tab, setTab] = useState(initialWhy ? "Events" : "Overview");
  const [focus, setFocus] = useState({});
  const [since, setSince] = useState("24h");
  const status = useData("status", {});
  const summary = useData("summary", { since }, 10000);
  const View = tabs[tab];
  const select = useCallback((e) => setSince(e.target.value), []);
  const open = useCallback((name) => {
    setFocus({});
    setTab(name);
  }, []);
  const go = useCallback((name, to) => {
    setFocus(to || {});
    setTab(name);
  }, []);
  return (
    <>
      <header>
        <img
          className="logo"
          src="./icon-32.png"
          srcSet="./icon-32.png 1x, ./icon-64.png 2x"
          width="28"
          height="28"
          alt=""
        />
        <h1>pqc-netgate</h1>
        <span className="mode">{status.data ? `${status.data.mode} mode` : status.error ? "not connected" : ""}</span>
        <nav>
          {Object.keys(tabs).map((name) => (
            <button
              key={name}
              className={name === tab ? "on" : ""}
              aria-current={name === tab ? "page" : undefined}
              onClick={() => open(name)}
            >
              {name}
            </button>
          ))}
        </nav>
        <select value={since} onChange={select} aria-label="Period">
          <option value="1h">Last hour</option>
          <option value="24h">Last 24 hours</option>
          <option value="7d">Last 7 days</option>
          <option value="30d">Last 30 days</option>
        </select>
        {status.at && <span className="updated">Updated {status.at.toLocaleTimeString()}</span>}
      </header>
      <main>
        <Notes status={status} summary={summary} since={since} />
        <View since={since} focus={focus} go={go} status={status} summary={{ ...summary, since }} />
      </main>
    </>
  );
}

createRoot(document.getElementById("root")).render(<App />);
