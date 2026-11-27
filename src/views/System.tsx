import { useMemo, useState } from "react";
import { bytes, rpc } from "../api";
import { useAction, usePoll } from "../hooks";
import type { PackageFinding, PersistenceEntry, ProcessInfo, SocketEntry } from "../types";
import { Button, Empty, Notice, Page, Panel, Tabs, Tag } from "../ui";

type Tab = "processes" | "connections" | "persistence" | "software";

export default function SystemView() {
  const [tab, setTab] = useState<Tab>("processes");
  return (
    <Page title="System">
      <Tabs
        value={tab}
        onChange={setTab}
        items={[
          ["processes", "Processes"],
          ["connections", "Connections"],
          ["persistence", "Persistence"],
          ["software", "Vulnerable software"],
        ]}
      />
      {tab === "processes" && <Processes />}
      {tab === "connections" && <Connections />}
      {tab === "persistence" && <Persistence />}
      {tab === "software" && <Software />}
    </Page>
  );
}

interface Node {
  p: ProcessInfo;
  depth: number;
}

function flattenTree(list: ProcessInfo[], filter: string): Node[] {
  const byParent = new Map<number | null, ProcessInfo[]>();
  const pids = new Set(list.map((p) => p.pid));
  for (const p of list) {
    const parent = p.parent !== null && pids.has(p.parent) ? p.parent : null;
    byParent.set(parent, [...(byParent.get(parent) ?? []), p]);
  }
  const out: Node[] = [];
  const walk = (parent: number | null, depth: number) => {
    for (const p of (byParent.get(parent) ?? []).sort((a, b) => a.pid - b.pid)) {
      out.push({ p, depth });
      walk(p.pid, depth + 1);
    }
  };
  walk(null, 0);
  if (!filter) return out;
  const f = filter.toLowerCase();
  return out.filter((n) => n.p.name.toLowerCase().includes(f) || String(n.p.pid) === f || (n.p.exe ?? "").toLowerCase().includes(f));
}

function Processes() {
  const procs = usePoll(() => rpc({ type: "Processes" }, "Processes"), 3000);
  const [filter, setFilter] = useState("");
  const act = useAction();
  const rows = useMemo(() => flattenTree(procs.data ?? [], filter), [procs.data, filter]);

  const kill = (p: ProcessInfo) =>
    act.run(async () => {
      if (!window.confirm(`Terminate ${p.name} (pid ${p.pid})?`)) return;
      await rpc({ type: "KillProcess", data: { pid: p.pid } }, "Ok");
      await procs.refresh();
    });

  return (
    <Panel aside={<input placeholder="Filter by name, path or pid" value={filter} onChange={(e) => setFilter(e.target.value)} />}>
      {act.error && <Notice kind="error">{act.error}</Notice>}
      <table className="table dense">
        <thead>
          <tr>
            <th>Process</th>
            <th className="num">PID</th>
            <th className="num">CPU</th>
            <th className="num">Memory</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {rows.map(({ p, depth }) => (
            <tr key={p.pid}>
              <td>
                <span style={{ paddingLeft: depth * 14 }} title={p.exe ?? ""}>
                  {p.name}
                </span>
              </td>
              <td className="num mono">{p.pid}</td>
              <td className={`num mono ${p.cpu > 50 ? "hot" : ""}`}>{p.cpu.toFixed(1)}%</td>
              <td className="num mono">{bytes(p.memory)}</td>
              <td className="actions">
                <button className="link danger" onClick={() => kill(p)} disabled={act.busy}>
                  End
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </Panel>
  );
}

function Connections() {
  const socks = usePoll(() => rpc({ type: "Sockets" }, "Sockets"), 4000);
  const [onlyRemote, setOnlyRemote] = useState(true);
  const rows = (socks.data ?? []).filter(
    (s: SocketEntry) => !onlyRemote || (s.state === "ESTABLISHED" && !s.remote.startsWith("127.") && !s.remote.startsWith("[::1]")),
  );
  return (
    <Panel
      aside={
        <label className="row gap-s small">
          <input type="checkbox" checked={onlyRemote} onChange={(e) => setOnlyRemote(e.target.checked)} />
          Established remote only
        </label>
      }
    >
      {rows.length === 0 ? (
        <Empty>No matching connections.</Empty>
      ) : (
        <table className="table dense">
          <thead>
            <tr>
              <th>Process</th>
              <th>Proto</th>
              <th>Local</th>
              <th>Remote</th>
              <th>State</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((s, i) => (
              <tr key={`${s.protocol}${s.local}${s.remote}${i}`}>
                <td>
                  {s.process ?? "—"}
                  {s.pid !== null && <span className="muted"> · {s.pid}</span>}
                </td>
                <td className="mono">{s.protocol}</td>
                <td className="mono">{s.local}</td>
                <td className="mono">{s.remote}</td>
                <td className="mono small">{s.state}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Panel>
  );
}

function Persistence() {
  const items = usePoll(() => rpc({ type: "Persistence" }, "Persistence"), 60000);
  const sorted = [...(items.data ?? [])].sort((a: PersistenceEntry, b: PersistenceEntry) => Number(b.suspicious) - Number(a.suspicious));
  return (
    <Panel aside={<Button kind="ghost" onClick={items.refresh}>Rescan</Button>}>
      {sorted.length === 0 ? (
        <Empty>{items.data ? "No autostart entries found." : "Scanning…"}</Empty>
      ) : (
        <ul className="list">
          {sorted.map((e, i) => (
            <li key={`${e.location}${e.name}${i}`} className={`list-item ${e.suspicious ? "sev-critical" : ""}`}>
              <div className="list-main">
                <div className="row gap-s">
                  <strong>{e.name}</strong>
                  <Tag tone="muted">{e.kind}</Tag>
                  {e.suspicious && <Tag tone="alert">review</Tag>}
                </div>
                <code className="path">{e.command}</code>
                <div className="muted small">
                  {e.location}
                  {e.note && ` · ${e.note}`}
                </div>
              </div>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function Software() {
  const findings = usePoll(() => rpc({ type: "PackageAudit" }, "Packages"), 300000);
  return (
    <Panel aside={<Button kind="ghost" onClick={findings.refresh}>Re-audit</Button>}>
      <p className="muted small">Installed packages checked against the offline advisory manifest.</p>
      {findings.data === null ? (
        <Empty>Auditing installed software…</Empty>
      ) : findings.data.length === 0 ? (
        <Empty>No known-vulnerable versions found.</Empty>
      ) : (
        <ul className="list">
          {findings.data.map((f: PackageFinding, i) => (
            <li key={`${f.advisory}${f.package.name}${i}`} className={`list-item sev-${f.severity}`}>
              <div className="list-main">
                <div className="row gap-s">
                  <strong>
                    {f.package.name} {f.package.version}
                  </strong>
                  <Tag tone={f.severity === "critical" ? "alert" : "plain"}>{f.advisory}</Tag>
                </div>
                <div>{f.summary}</div>
                {f.fixed_in && <div className="muted small">Fixed in {f.fixed_in}</div>}
              </div>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
