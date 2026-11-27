import { useEffect, useRef, useState } from "react";
import { rpc, when } from "../api";
import type { Detection, Finding, SecurityEvent } from "../types";
import { Empty, Page, Panel, Tag } from "../ui";

export function describeFinding(f: Finding): string {
  switch (f.kind) {
    case "known_hash":
      return `Known malware hash (${f.source})`;
    case "yara":
      return `YARA rule ${f.rule}`;
    case "high_entropy":
      return `Packed/encrypted section ${f.section} (entropy ${f.entropy.toFixed(2)})`;
    case "anomalous_entry_point":
      return f.detail;
    case "suspicious_import":
      return `Imports ${f.name}`;
    case "suspicious_string":
      return `Contains ${f.value}`;
  }
}

export function DetectionList({ detections }: { detections: Detection[] }) {
  return (
    <ul className="list">
      {detections.map((d) => (
        <li key={d.path + d.sha256} className="list-item">
          <div className="list-main">
            <code className="path">{d.path}</code>
            <div className="muted">{d.findings.map(describeFinding).join(" · ")}</div>
          </div>
          <div className="list-side">
            <Tag tone={d.score >= 70 ? "alert" : "plain"}>score {d.score}</Tag>
            {d.action && <span className="muted">{d.action}</span>}
          </div>
        </li>
      ))}
    </ul>
  );
}

const FILTERS = ["all", "malware", "ransomware", "network", "hardware", "usb", "system"] as const;

export default function Threats() {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [filter, setFilter] = useState<(typeof FILTERS)[number]>("all");
  const latest = useRef(0);

  useEffect(() => {
    let alive = true;
    const pull = async () => {
      if (document.hidden) return;
      try {
        const r = await rpc({ type: "Events", data: { since: latest.current, limit: 500 } }, "Events");
        if (!alive || r.events.length === 0) return;
        latest.current = r.latest;
        setEvents((prev) => [...r.events.reverse(), ...prev].slice(0, 1000));
      } catch {
        /* offline banner is shown by the shell */
      }
    };
    pull();
    const id = window.setInterval(pull, 2000);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, []);

  const shown = events.filter((e) => filter === "all" || e.category === filter);
  return (
    <Page
      title="Threats & events"
      actions={
        <select value={filter} onChange={(e) => setFilter(e.target.value as (typeof FILTERS)[number])}>
          {FILTERS.map((f) => (
            <option key={f} value={f}>
              {f === "all" ? "All categories" : f[0].toUpperCase() + f.slice(1)}
            </option>
          ))}
        </select>
      }
    >
      <Panel>
        {shown.length === 0 ? (
          <Empty>No events yet.</Empty>
        ) : (
          <ul className="list">
            {shown.map((e) => (
              <li key={e.seq} className={`list-item sev-${e.severity}`}>
                <div className="list-main">
                  <div className="row gap-s">
                    <strong>{e.title}</strong>
                    <Tag tone="muted">{e.category}</Tag>
                  </div>
                  <div>{e.detail}</div>
                  {e.path && <code className="path">{e.path}</code>}
                </div>
                <div className="list-side">
                  <span className="muted">{when(e.ts)}</span>
                  {e.pid !== null && <span className="muted">pid {e.pid}</span>}
                  {e.action && <Tag tone={e.severity === "critical" ? "alert" : "plain"}>{e.action}</Tag>}
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </Page>
  );
}
