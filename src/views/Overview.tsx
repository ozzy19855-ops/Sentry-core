import { open } from "@tauri-apps/plugin-dialog";
import { useState } from "react";
import { bytes, duration, rpc } from "../api";
import { useAction } from "../hooks";
import type { ScanReport, ShieldState, StatusReport } from "../types";
import { Button, Notice, Page, Panel, Shield, Stat } from "../ui";
import type { View } from "../App";
import { DetectionList } from "./Threats";

const SIGN = {
  ok: "M17 24.5l5 5 9-11",
  warn: "M24 15v11M24 32v1",
  idle: "M18 24h12",
};

function Posture({ shields, known }: { shields: [string, ShieldState][]; known: boolean }) {
  const active = shields.filter(([, state]) => state === "active").length;
  const degraded = shields.filter(([, state]) => state === "degraded").length;
  const idle = shields.filter(([, state]) => state === "off").map(([name]) => name);
  const tone = !known ? "idle" : degraded > 0 ? "warn" : idle.length === 0 ? "ok" : "idle";
  const meta = !known
    ? "Waiting for the protection service"
    : tone === "warn"
      ? "Some shields are running in a reduced mode"
      : idle.length === 0
        ? "Nothing is switched off"
        : `Off: ${idle.join(", ")}`;
  return (
    <div className={`posture posture-${tone}`}>
      <svg className="posture-mark" viewBox="0 0 48 48" aria-hidden>
        <path className="plate" d="M24 3L44 14.5V29L24 45L4 29V14.5Z" />
        <path d={SIGN[tone]} />
      </svg>
      <div>
        <div className="posture-title">{known ? `${active} of ${shields.length} shields active` : "Status unavailable"}</div>
        <div className="posture-meta">{meta}</div>
      </div>
    </div>
  );
}

export default function Overview({ status, onNavigate }: { status: StatusReport | null; onNavigate: (v: View) => void }) {
  const scan = useAction();
  const [report, setReport] = useState<ScanReport | null>(null);

  const scanFolder = async () => {
    const picked = await open({ directory: true, multiple: false, title: "Choose a folder to scan" });
    if (typeof picked !== "string") return;
    const r = await scan.run(() => rpc({ type: "ScanPath", data: { path: picked } }, "Scan"));
    if (r) setReport(r);
  };

  const s = status;
  const shields: [string, ShieldState][] = [
    ["Real-time guard", s?.realtime ?? "off"],
    ["Execution blocking", s?.exec_gate ?? "off"],
    ["Ransomware tripwires", s?.canary ?? "off"],
    ["DNS sinkhole", s?.dns ?? "off"],
    ["VPN tunnel", s?.vpn ?? "off"],
    ["Kill switch", s?.kill_switch ?? "off"],
    ["Camera · mic · USB", s?.hardware ?? "off"],
  ];
  return (
    <Page
      title="Overview"
      actions={
        <Button kind="primary" onClick={scanFolder} disabled={scan.busy || !s}>
          {scan.busy ? "Scanning…" : "Scan a folder"}
        </Button>
      }
    >
      {s?.shadow_mode && (
        <Notice>
          Shadow mode is on: threats are logged and alerted but nothing is quarantined or terminated.{" "}
          <button className="link" onClick={() => onNavigate("settings")}>
            Change
          </button>
        </Notice>
      )}
      <Panel>
        <Posture shields={shields} known={s !== null} />
        <div className="grid shields">
          {shields.map(([label, state]) => (
            <Shield
              key={label}
              label={label}
              state={state}
              detail={
                label === "Execution blocking" && state === "degraded"
                  ? "Post-write scanning"
                  : label === "Kill switch" && state === "degraded"
                    ? "Armed, no tunnel"
                    : undefined
              }
            />
          ))}
        </div>
      </Panel>
      <div className="grid stats six">
        <Stat label="Threats neutralised" value={s?.threats_blocked ?? "—"} />
        <Stat label="In quarantine" value={s?.quarantined ?? "—"} />
        <Stat label="Hash signatures" value={s ? s.signatures.toLocaleString() : "—"} />
        <Stat label="YARA rules" value={s?.yara_rules ?? "—"} />
        <Stat label="Service memory" value={s ? bytes(s.rss_bytes) : "—"} />
        <Stat label="Uptime" value={s ? duration(s.uptime_secs) : "—"} />
      </div>
      {scan.error && <Notice kind="error">{scan.error}</Notice>}
      {report && (
        <Panel title="Scan result" aside={<span className="muted">{report.files_scanned.toLocaleString()} files · {bytes(report.bytes_scanned)} · {(report.elapsed_ms / 1000).toFixed(1)} s</span>}>
          {report.detections.length === 0 ? <p className="muted">No threats found</p> : <DetectionList detections={report.detections} />}
        </Panel>
      )}
      {s && <p className="footnote">{s.os} · service {s.version}</p>}
    </Page>
  );
}
