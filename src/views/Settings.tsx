import { useEffect, useState } from "react";
import { rpc } from "../api";
import { useAction, usePoll } from "../hooks";
import type { EngineConfig } from "../types";
import { Button, Notice, Page, Panel, Toggle } from "../ui";
import type { Theme } from "../App";

const lines = (s: string) =>
  s
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);

export default function Settings({ theme, onTheme }: { theme: Theme; onTheme: (t: Theme) => void }) {
  const cfg = usePoll(() => rpc({ type: "GetConfig" }, "Config"), 60000);
  const act = useAction();
  const [draft, setDraft] = useState<EngineConfig | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    if (cfg.data && !draft) setDraft(cfg.data);
  }, [cfg.data, draft]);

  const patch = (p: Partial<EngineConfig>) => {
    setSaved(false);
    setDraft((d) => (d ? { ...d, ...p } : d));
  };

  const save = () =>
    act.run(async () => {
      if (!draft) return;
      const next = await rpc({ type: "SetConfig", data: draft }, "Config");
      cfg.setData(next);
      setDraft(next);
      setSaved(true);
    });

  const dirty = draft && cfg.data && JSON.stringify(draft) !== JSON.stringify(cfg.data);

  return (
    <Page
      title="Settings"
      actions={
        <Button kind="primary" onClick={save} disabled={!dirty || act.busy}>
          {act.busy ? "Applying…" : "Apply changes"}
        </Button>
      }
    >
      {act.error && <Notice kind="error">{act.error}</Notice>}
      {saved && !dirty && <Notice>Settings applied.</Notice>}
      <div className="grid two">
        <Panel title="Protection">
          {draft ? (
            <>
              <Toggle
                label="Shadow mode"
                hint="Log and alert only; never quarantine or terminate."
                checked={draft.shadow_mode}
                onChange={(v) => patch({ shadow_mode: v })}
              />
              <Toggle label="Real-time file guard" checked={draft.realtime_enabled} onChange={(v) => patch({ realtime_enabled: v })} />
              <Toggle
                label="Block flagged programs before they run"
                hint="Linux fanotify; Windows scans on write instead."
                checked={draft.exec_gate_enabled}
                onChange={(v) => patch({ exec_gate_enabled: v })}
              />
              <Toggle label="Ransomware tripwires" checked={draft.canary_enabled} onChange={(v) => patch({ canary_enabled: v })} />
              <label className="stack small">
                Entropy threshold ({draft.entropy_threshold.toFixed(2)})
                <input
                  type="range"
                  min={6.5}
                  max={7.9}
                  step={0.05}
                  value={draft.entropy_threshold}
                  onChange={(e) => patch({ entropy_threshold: Number(e.target.value) })}
                />
              </label>
              <label className="stack small">
                Bulk-rename trigger: {draft.bulk_rename_threshold} renames in {draft.bulk_rename_window_secs}s
                <input
                  type="range"
                  min={10}
                  max={200}
                  step={5}
                  value={draft.bulk_rename_threshold}
                  onChange={(e) => patch({ bulk_rename_threshold: Number(e.target.value) })}
                />
              </label>
            </>
          ) : (
            <p className="muted">Waiting for the protection service…</p>
          )}
        </Panel>
        <Panel title="Appearance">
          <div className="segmented">
            {(["system", "light", "dark"] as Theme[]).map((t) => (
              <button key={t} className={theme === t ? "is-active" : ""} onClick={() => onTheme(t)}>
                {t[0].toUpperCase() + t.slice(1)}
              </button>
            ))}
          </div>
        </Panel>
      </div>
      {draft && (
        <div className="grid two">
          <Panel title="Developer exclusions">
            <p className="muted small">
              Glob patterns or path prefixes, one per line. Excluded paths are never scanned, blocked or counted toward ransomware
              heuristics.
            </p>
            <textarea className="mono" rows={8} value={draft.exclusions.join("\n")} onChange={(e) => patch({ exclusions: lines(e.target.value) })} />
          </Panel>
          <Panel title="Trusted processes & extra folders">
            <p className="muted small">Processes (name or full path) never terminated by the ransomware guard, e.g. backup or sync tools.</p>
            <textarea
              className="mono"
              rows={4}
              value={draft.process_allowlist.join("\n")}
              onChange={(e) => patch({ process_allowlist: lines(e.target.value) })}
            />
            <p className="muted small">Additional folders to watch in real time.</p>
            <textarea
              className="mono"
              rows={3}
              value={draft.extra_watch_paths.join("\n")}
              onChange={(e) => patch({ extra_watch_paths: lines(e.target.value) })}
            />
          </Panel>
        </div>
      )}
    </Page>
  );
}
