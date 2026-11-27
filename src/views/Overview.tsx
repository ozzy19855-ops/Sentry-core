import { open } from "@tauri-apps/plugin-dialog";
import { useState } from "react";
import { bytes, duration, rpc } from "../api";
import { useAction } from "../hooks";
import type { ScanReport, StatusReport } from "../types";
import { Button, Notice, Page, Panel, Shield, Stat } from "../ui";
import type { View } from "../App";
import { DetectionList } from "./Threats";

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
      <div className="grid shields">
        <Shield label="Real-time guard" state={s?.realtime ?? "off"} />
        <Shield
          label="Execution blocking"
          state={s?.exec_gate ?? "off"}
          detail={s?.exec_gate === "degraded" ? "post-write scanning" : undefined}
        />
        <Shield label="Ransomware tripwires" state={s?.canary ?? "off"} />
        <Shield label="DNS sinkhole" state={s?.dns ?? "off"} />
        <Shield label="VPN tunnel" state={s?.vpn ?? "off"} />
        <Shield label="Kill switch" state={s?.kill_switch ?? "off"} detail={s?.kill_switch === "degraded" ? "armed, no tunnel" : undefined} />
        <Shield label="Camera · mic · USB" state={s?.hardware ?? "off"} />
      </div>
      <div className="grid stats">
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
          {report.detections.length === 0 ? <p className="muted">No threats found.</p> : <DetectionList detections={report.detections} />}
        </Panel>
      )}
      {s && <p className="footnote">{s.os} · service {s.version}</p>}
    </Page>
  );
}
