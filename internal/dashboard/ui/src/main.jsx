import React, { useCallback, useEffect, useState } from "react";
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
  const [state, setState] = useState({ data: null, error: null });
  const key = JSON.stringify(params);
  useEffect(() => {
    let live = true;
    const load = () =>
      ask(name, JSON.parse(key)).then(
        (data) => live && setState({ data, error: null }),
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

const postures = {
  PQC_NEGOTIATED: ["Post-quantum", "good"],
  PQC_OFFERED: ["Post-quantum offered", "good"],
  PQC_OFFERED_SERVER_CLASSICAL: ["Server answered classically", "warn"],
  CLIENT_CLASSICAL_ONLY: ["Program is classical only", "warn"],
  LEGACY_WEAK_TLS: ["Weak TLS", "bad"],
  PLAINTEXT: ["Plaintext", "bad"],
  UNKNOWN: ["Unknown", ""],
};

function Posture({ value }) {
  const [label, tone] = postures[value] || [value, ""];
  return <span className={tone}>{label}</span>;
}

function Table({ columns, rows, empty }) {
  if (!rows || rows.length === 0) return <p className="note">{empty}</p>;
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.title} className={c.num ? "num" : ""}>{c.title}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              {columns.map((c) => (
                <td key={c.title} className={c.num ? "num" : ""}>{c.cell(row)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Overview({ since }) {
  const { data, error } = useData("summary", { since });
  const fresh = useData("new", { since }, 15000);
  if (error) return <p className="error">{error}</p>;
  if (!data) return <p className="note">Loading</p>;
  const cards = Object.entries(data).filter(([, v]) => typeof v === "number");
  const coverage = data.coverage || {};
  return (
    <>
      <div className="cards">
        {cards.map(([k, v]) => (
          <div className="card" key={k}>
            <b>{v.toLocaleString()}</b>
            <span>{k.replace(/_/g, " ")}</span>
          </div>
        ))}
      </div>
      <h2>Connected to for the first time</h2>
      <Table
        empty="Nothing new in this period."
        rows={fresh.data}
        columns={[
          { title: "First seen", cell: (r) => new Date(r.first_seen).toLocaleString() },
          { title: "Destination", cell: (r) => r.destination },
          { title: "Program", cell: (r) => r.process },
        ]}
      />
      <h2>Coverage</h2>
      <div className="why">
        <dl>
          {Object.entries(coverage).map(([k, v]) => (
            <React.Fragment key={k}>
              <dt>{k.replace(/_/g, " ")}</dt>
              <dd>{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd>
            </React.Fragment>
          ))}
        </dl>
      </div>
    </>
  );
}

function Grouped({ since }) {
  const [by, setBy] = useState("process");
  const { data, error } = useData("report", { since, group_by: by });
  return (
    <>
      <p>
        <label>
          Group by{" "}
          <select value={by} onChange={(e) => setBy(e.target.value)}>
            <option value="process">program</option>
            <option value="sni">destination</option>
            <option value="transport">transport</option>
          </select>
        </label>
      </p>
      {error && <p className="error">{error}</p>}
      <Table
        empty="No connections in this period."
        rows={data}
        columns={Object.keys((data && data[0]) || {}).map((k) => ({
          title: k.replace(/_/g, " "),
          num: typeof data[0][k] === "number",
          cell: (r) => (typeof r[k] === "object" ? JSON.stringify(r[k]) : String(r[k])),
        }))}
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

function Events({ since }) {
  const [blocked, setBlocked] = useState(false);
  const [host, setHost] = useState(initialWhy);
  const { data, error } = useData("events", { since, blocked }, 3000);
  const rows = ((data && data.events) || []).filter((e) => e.src_ip || e.dst_ip).slice(-500).reverse();
  const peer = (e) => e.sni || (e.direction === "inbound" ? e.src_ip : e.dst_ip);
  return (
    <>
      {host && <Why host={host} close={() => setHost(null)} />}
      <p>
        <label>
          <input type="checkbox" checked={blocked} onChange={(e) => setBlocked(e.target.checked)} /> Refused only
        </label>
      </p>
      {error && <p className="error">{error}</p>}
      <Table
        empty="No events in this period."
        rows={rows}
        columns={[
          { title: "Time", cell: (e) => new Date(e.time).toLocaleString() },
          { title: "Result", cell: (e) => (e.verdict === "drop" ? <span className="bad">refused</span> : e.verdict) },
          { title: "Server", cell: (e) => <button className="link" onClick={() => setHost(peer(e))}>{peer(e)}</button> },
          { title: "Posture", cell: (e) => <Posture value={e.posture} /> },
          { title: "Program", cell: (e) => e.process || "" },
          { title: "Protocol", cell: (e) => e.protocol || e.transport || "tcp" },
          { title: "Reason", cell: (e) => e.reason || "" },
        ]}
      />
    </>
  );
}

function Rules() {
  const { data, error } = useData("rules", {}, 30000);
  if (error) return <p className="error">{error}</p>;
  return (
    <Table
      empty="The daemon is running without a rule set."
      rows={data}
      columns={[
        { title: "Rule", cell: (r) => r.id },
        { title: "Severity", cell: (r) => r.severity },
        { title: "Description", cell: (r) => r.description + (r.off ? " (turned off)" : "") },
      ]}
    />
  );
}

function Cbom() {
  const { data, error } = useData("cbom", {}, 30000);
  if (error) return <p className="error">{error}</p>;
  return (
    <Table
      empty="Nothing has been negotiated yet."
      rows={data && data.components}
      columns={[
        { title: "Component", cell: (c) => c.name },
        { title: "Type", cell: (c) => (c.cryptoProperties && c.cryptoProperties.assetType) || c.type },
      ]}
    />
  );
}

const tabs = { Overview, "Programs and destinations": Grouped, Events, Rules, "Bill of materials": Cbom };

function App() {
  const [tab, setTab] = useState(initialWhy ? "Events" : "Overview");
  const [since, setSince] = useState("24h");
  const status = useData("status", {});
  const View = tabs[tab];
  const select = useCallback((e) => setSince(e.target.value), []);
  return (
    <>
      <header>
        <h1>pqc-netgate</h1>
        <span className="mode">{status.data ? `${status.data.mode} mode` : status.error}</span>
        <nav>
          {Object.keys(tabs).map((name) => (
            <button key={name} className={name === tab ? "on" : ""} onClick={() => setTab(name)}>{name}</button>
          ))}
        </nav>
        <select value={since} onChange={select} aria-label="Period">
          <option value="1h">Last hour</option>
          <option value="24h">Last 24 hours</option>
          <option value="7d">Last 7 days</option>
          <option value="30d">Last 30 days</option>
        </select>
      </header>
      <main>
        <View since={since} />
      </main>
    </>
  );
}

createRoot(document.getElementById("root")).render(<App />);
