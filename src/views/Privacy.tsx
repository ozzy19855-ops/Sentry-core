import { useEffect, useState } from "react";
import { bytes, local, rpc } from "../api";
import { useAction, usePoll } from "../hooks";
import type { CleanReport, CleanerTarget } from "../types";
import { Button, Empty, Notice, Page, Panel, Tag, Toggle } from "../ui";

export default function Privacy() {
  const media = usePoll(() => rpc({ type: "MediaUsers" }, "MediaUsers"), 2000);
  const cfg = usePoll(() => rpc({ type: "GetConfig" }, "Config"), 15000);
  const act = useAction();
  const [autoClear, setAutoClear] = useState(true);

  const approve = (process: string) =>
    act.run(async () => {
      if (!cfg.data) return;
      const approved = Array.from(new Set([...cfg.data.approved_media_apps, process]));
      cfg.setData(await rpc({ type: "SetConfig", data: { ...cfg.data, approved_media_apps: approved } }, "Config"));
      await media.refresh();
    });

  return (
    <Page title="Privacy">
      {act.error && <Notice kind="error">{act.error}</Notice>}
      <div className="grid two">
        <Panel title="Camera & microphone">
          {(media.data ?? []).length === 0 ? (
            <Empty>No app is using the camera or microphone.</Empty>
          ) : (
            <ul className="list">
              {(media.data ?? []).map((m) => (
                <li key={`${m.process}-${m.device}`} className="list-item">
                  <div className="list-main">
                    <strong>{m.kind === "camera" ? "Camera" : "Microphone"}</strong>
                    <code className="path">{m.process}</code>
                    <div className="muted small">
                      {m.device}
                      {m.pid !== null && ` · pid ${m.pid}`}
                    </div>
                  </div>
                  {m.approved ? (
                    <Tag tone="muted">approved</Tag>
                  ) : (
                    <Button kind="ghost" onClick={() => approve(m.process)} disabled={act.busy}>
                      Approve
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Clipboard & USB">
          <Toggle
            label="Auto-clear copied passwords after 30 s"
            hint="Wallet-address swap detection is always on."
            checked={autoClear}
            onChange={(on) => {
              setAutoClear(on);
              local("clipboard_auto_clear", { enabled: on });
            }}
          />
          <Toggle
            label="Scan USB drives when they are mounted"
            hint="New keyboards that appear unexpectedly are always reported (BadUSB)."
            checked={cfg.data?.usb_autoscan ?? true}
            disabled={!cfg.data || act.busy}
            onChange={(on) =>
              act.run(async () => {
                if (cfg.data) cfg.setData(await rpc({ type: "SetConfig", data: { ...cfg.data, usb_autoscan: on } }, "Config"));
              })
            }
          />
        </Panel>
      </div>
      <Cleaner />
    </Page>
  );
}

function Cleaner() {
  const [userTargets, setUserTargets] = useState<CleanerTarget[]>([]);
  const [systemTargets, setSystemTargets] = useState<CleanerTarget[]>([]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [result, setResult] = useState<CleanReport | null>(null);
  const act = useAction();

  useEffect(() => {
    local<CleanerTarget[]>("user_cleaner_targets").then((t) => {
      setUserTargets(t);
      setSelected((s) => new Set([...s, ...t.filter((x) => x.default_selected).map((x) => `user:${x.id}`)]));
    });
    rpc({ type: "CleanerTargets" }, "CleanerTargets")
      .then((t) => {
        setSystemTargets(t);
        setSelected((s) => new Set([...s, ...t.filter((x) => x.default_selected).map((x) => `system:${x.id}`)]));
      })
      .catch(() => setSystemTargets([]));
  }, []);

  const toggle = (key: string, on: boolean) =>
    setSelected((s) => {
      const next = new Set(s);
      if (on) next.add(key);
      else next.delete(key);
      return next;
    });

  const clean = () =>
    act.run(async () => {
      const userIds = [...selected].filter((k) => k.startsWith("user:")).map((k) => k.slice(5));
      const sysIds = [...selected].filter((k) => k.startsWith("system:")).map((k) => k.slice(7));
      const total: CleanReport = { files_removed: 0, bytes_freed: 0, errors: [] };
      if (userIds.length) {
        const r = await local<CleanReport>("user_clean", { targets: userIds });
        total.files_removed += r.files_removed;
        total.bytes_freed += r.bytes_freed;
        total.errors.push(...r.errors);
      }
      if (sysIds.length) {
        const r = await rpc({ type: "CleanSystem", data: { targets: sysIds } }, "Cleaned");
        total.files_removed += r.files_removed;
        total.bytes_freed += r.bytes_freed;
        total.errors.push(...r.errors);
      }
      setResult(total);
    });

  const row = (scope: string, t: CleanerTarget) => (
    <Toggle
      key={`${scope}:${t.id}`}
      label={t.label}
      hint={t.description}
      checked={selected.has(`${scope}:${t.id}`)}
      onChange={(on) => toggle(`${scope}:${t.id}`, on)}
    />
  );

  return (
    <Panel
      title="Privacy cleaner"
      aside={
        <Button kind="primary" onClick={clean} disabled={act.busy || selected.size === 0}>
          {act.busy ? "Cleaning…" : "Clean selected"}
        </Button>
      }
    >
      <p className="muted small">Close your browsers first; files that are in use are skipped.</p>
      <div className="grid two">
        <div>
          <h3>Your account</h3>
          {userTargets.map((t) => row("user", t))}
        </div>
        <div>
          <h3>System</h3>
          {systemTargets.length === 0 ? <Empty>Requires the protection service.</Empty> : systemTargets.map((t) => row("system", t))}
        </div>
      </div>
      {act.error && <Notice kind="error">{act.error}</Notice>}
      {result && (
        <Notice>
          Removed {result.files_removed.toLocaleString()} files ({bytes(result.bytes_freed)}).
          {result.errors.length > 0 && ` ${result.errors.length} items could not be removed.`}
        </Notice>
      )}
    </Panel>
  );
}
