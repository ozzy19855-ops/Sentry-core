import { useState, type DragEvent } from "react";
import { bytes, rpc } from "../api";
import { useAction, usePoll } from "../hooks";
import TunnelRoute from "../TunnelRoute";
import type { AppTarget, EngineConfig, VpnConfig, VpnMode, VpnState } from "../types";
import { Button, Empty, Notice, Page, Panel, Stat, State, Tabs, Tag, Toggle, type Tone } from "../ui";

const STATE_TONE: Record<VpnState, Tone> = { connected: "ok", connecting: "warn", dropped: "bad", disconnected: "off" };
const STATE_WORD: Record<VpnState, string> = { connected: "Connected", connecting: "Connecting", dropped: "Dropped", disconnected: "Disconnected" };

export default function Network() {
  const vpn = usePoll(() => rpc({ type: "VpnStatus" }, "Vpn"), 2000);
  const profiles = usePoll(() => rpc({ type: "VpnProfiles" }, "VpnProfiles"), 10000);
  const dns = usePoll(() => rpc({ type: "DnsStats" }, "Dns"), 3000);
  const cfg = usePoll(() => rpc({ type: "GetConfig" }, "Config"), 10000);
  const status = usePoll(() => rpc({ type: "Status" }, "Status"), 30000);
  const act = useAction();
  const [dragging, setDragging] = useState(false);
  const [tab, setTab] = useState<VpnMode | null>(null);
  const [link, setLink] = useState("");
  const [linkName, setLinkName] = useState("");

  const isWindows = status.data?.os.toLowerCase().includes("windows") ?? false;

  const importText = (name: string, conf: string) =>
    act.run(async () => {
      profiles.setData(await rpc({ type: "VpnImportConf", data: { name, conf } }, "VpnProfiles"));
    });

  const onDrop = async (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    for (const file of Array.from(e.dataTransfer.files)) {
      if (!file.name.endsWith(".conf")) continue;
      await importText(file.name, await file.text());
    }
  };

  const onPick = async (files: FileList | null) => {
    for (const file of Array.from(files ?? [])) await importText(file.name, await file.text());
  };

  const registerWarp = () =>
    act.run(async () => {
      profiles.setData(await rpc({ type: "VpnRegisterWarp", data: { name: "Cloudflare WARP" } }, "VpnProfiles"));
    });

  const importLink = () =>
    act.run(async () => {
      profiles.setData(await rpc({ type: "VpnImportConf", data: { name: linkName.trim(), conf: link.trim() } }, "VpnProfiles"));
      setLink("");
      setLinkName("");
    });

  const connect = (name: string) =>
    act.run(async () => {
      vpn.setData(await rpc({ type: "VpnConnect", data: { name } }, "Vpn"));
      await cfg.refresh();
    });
  const disconnect = () => act.run(async () => vpn.setData(await rpc({ type: "VpnDisconnect" }, "Vpn")));
  const removeProfile = (name: string) =>
    act.run(async () => {
      if (!window.confirm(`Delete profile ${name}?`)) return;
      profiles.setData(await rpc({ type: "VpnDeleteProfile", data: { name } }, "VpnProfiles"));
    });

  const updateConfig = (patch: Partial<EngineConfig>) =>
    act.run(async () => {
      const current = await rpc({ type: "GetConfig" }, "Config");
      cfg.setData(await rpc({ type: "SetConfig", data: { ...current, ...patch } }, "Config"));
    });

  const updateVpn = (patch: Partial<VpnConfig>) => cfg.data && updateConfig({ vpn: { ...cfg.data.vpn, ...patch } });

  const v = vpn.data;
  const d = dns.data;
  const mode: VpnMode = tab ?? v?.mode ?? "speed";
  const engaged = v !== null && v.state !== "disconnected";
  const visible = (profiles.data ?? []).filter((p) => p.mode === mode);
  const timezoneKey = mode === "speed" ? "timezone_sync_speed" : "timezone_sync_stealth";

  const switchMode = (next: VpnMode) => {
    setTab(next);
    if (engaged && !(profiles.data ?? []).some((p) => p.mode === next)) return;
    act.run(async () => {
      vpn.setData(await rpc({ type: "VpnSetMode", data: { mode: next } }, "Vpn"));
      await cfg.refresh();
    });
  };
  return (
    <Page title="Network">
      {act.error && <Notice kind="error">{act.error}</Notice>}

      <Panel
        title="VPN"
        aside={
          engaged ? (
            <div className="row">
              <State tone={STATE_TONE[v.state]}>{STATE_WORD[v.state]}</State>
              <Button kind="danger" onClick={disconnect} disabled={act.busy}>
                Disconnect
              </Button>
            </div>
          ) : (
            <State tone={v?.error ? "bad" : "off"}>{v?.error ? "Error" : "Disconnected"}</State>
          )
        }
      >
        {v && <TunnelRoute v={v} />}
        <Tabs<VpnMode>
          value={mode}
          onChange={switchMode}
          items={[
            ["speed", "Speed / Gaming"],
            ["stealth", "Stealth"],
          ]}
        />
        <p className="muted small">
          {mode === "speed"
            ? "AmneziaWG or WireGuard over UDP, for the lowest latency"
            : "VLESS + REALITY over TCP, for networks that block or throttle UDP"}
        </p>
        {v?.state === "dropped" && (
          <Notice kind="error">
            {v.kill_switch_engaged ? "The tunnel is down and traffic is blocked. " : "The tunnel is down. "}
            {v.error}
          </Notice>
        )}
        {v && v.state !== "dropped" && v.error && <Notice kind="error">{v.error}</Notice>}
        {engaged && (
          <div className="grid stats flow">
            <Stat label="Profile" value={v.profile} />
            <Stat label="Protocol" value={v.protocol ?? "—"} />
            <Stat label="Endpoint" value={<span className="mono">{v.endpoint}</span>} />
            {v.mode === "speed" && (
              <Stat label="Last handshake" value={v.last_handshake_secs === null ? "pending" : `${v.last_handshake_secs}s ago`} />
            )}
            <Stat label="Received" value={bytes(v.rx_bytes)} />
            <Stat label="Sent" value={bytes(v.tx_bytes)} />
            {v.timezone && <Stat label="Time zone" value={v.timezone} />}
          </div>
        )}
        {mode === "speed" ? (
          <div
            className={`dropzone ${dragging ? "is-over" : ""}`}
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
          >
            Drop a WireGuard or AmneziaWG <code>.conf</code> here, or{" "}
            <label className="link">
              browse
              <input type="file" accept=".conf" hidden onChange={(e) => onPick(e.target.files)} />
            </label>
            <span className="muted"> · </span>
            <button className="link" onClick={registerWarp} disabled={act.busy}>
              register a free Cloudflare WARP profile
            </button>
          </div>
        ) : (
          <>
            {v && !v.stealth_available && (
              <Notice kind="alert">
                Stealth mode needs xray-core. Run the fetch-xray script that ships with SentryCore, or set SENTRY_XRAY_PATH for the service.
              </Notice>
            )}
            <form
              className="row gap-s"
              onSubmit={(e) => {
                e.preventDefault();
                importLink();
              }}
            >
              <input className="grow" value={link} onChange={(e) => setLink(e.target.value)} placeholder="vless://…" />
              <input value={linkName} onChange={(e) => setLinkName(e.target.value)} placeholder="Name (optional)" />
              <Button type="submit" kind="primary" disabled={act.busy || !link.trim()}>
                Import
              </Button>
            </form>
          </>
        )}
        {visible.length === 0 ? (
          <Empty>No profiles for this mode yet</Empty>
        ) : (
          <ul className="list">
            {visible.map((p) => (
              <li key={p.name} className="list-item">
                <div className="list-main">
                  <strong>{p.name}</strong>
                  <div className="muted mono">{[p.endpoint, p.addresses.join(", ")].filter(Boolean).join(" · ")}</div>
                </div>
                <div className="list-side row">
                  <Tag tone="muted">{p.protocol}</Tag>
                  <Tag tone="muted">{p.source}</Tag>
                  {v?.profile === p.name && (v.state === "connected" || v.state === "connecting") ? (
                    <State tone={STATE_TONE[v.state]}>{STATE_WORD[v.state]}</State>
                  ) : (
                    <Button kind="primary" onClick={() => connect(p.name)} disabled={act.busy}>
                      Connect
                    </Button>
                  )}
                  <Button kind="ghost" onClick={() => removeProfile(p.name)} disabled={act.busy}>
                    Delete
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <div className="grid two">
        <Panel title="Kill switch and leak protection">
          <Toggle
            label="Block all traffic outside the tunnel"
            hint="Stays armed if the tunnel drops; lifted only when you disconnect"
            checked={cfg.data?.kill_switch ?? true}
            disabled={!cfg.data || act.busy}
            onChange={(on) => updateConfig({ kill_switch: on })}
          />
          <Toggle
            label="Allow local network"
            hint="Printers, NAS and casting keep working while the kill switch is armed"
            checked={cfg.data?.allow_lan ?? false}
            disabled={!cfg.data || act.busy}
            onChange={(on) => updateConfig({ allow_lan: on })}
          />
          <Toggle
            label="Block WebRTC leaks"
            hint="Stops STUN/TURN on UDP 3478 and 19302 outside the tunnel while the VPN is on"
            checked={cfg.data?.vpn.webrtc_shield ?? true}
            disabled={!cfg.data || act.busy}
            onChange={(on) => updateVpn({ webrtc_shield: on })}
          />
          <Toggle
            label={mode === "speed" ? "Match time zone to the server (Speed)" : "Match time zone to the server (Stealth)"}
            hint="Restored on disconnect; the exit region comes from ipwho.is or ipapi.co"
            checked={cfg.data?.vpn[timezoneKey] ?? mode === "stealth"}
            disabled={!cfg.data || act.busy}
            onChange={(on) => updateVpn({ [timezoneKey]: on })}
          />
        </Panel>

        <Panel
          title="DNS sinkhole"
          aside={
            <Button kind="ghost" onClick={() => act.run(async () => dns.setData(await rpc({ type: "DnsReloadBlocklists" }, "Dns")))}>
              Reload lists
            </Button>
          }
        >
          {d?.running ? (
            <>
              <div className="grid stats compact">
                <Stat label="Queries" value={d.queries.toLocaleString()} />
                <Stat label="Blocked" value={d.blocked.toLocaleString()} />
                <Stat label="Blocklist" value={d.blocklist_size.toLocaleString()} />
              </div>
              <p className="muted small">
                Listening on <span className="mono">{d.listen}</span>. Point your system resolver here, or connect the VPN to route DNS
                through it automatically.
              </p>
              {d.recent_blocked.length > 0 && (
                <div className="chips">
                  {d.recent_blocked
                    .slice(-12)
                    .reverse()
                    .map((n, i) => (
                      <span key={n + i} className="chip mono">
                        {n}
                      </span>
                    ))}
                </div>
              )}
            </>
          ) : (
            <Empty>Sinkhole is off</Empty>
          )}
          <Toggle
            label="Enable DNS sinkhole"
            checked={cfg.data?.dns.enabled ?? false}
            disabled={!cfg.data || act.busy}
            onChange={(on) => cfg.data && updateConfig({ dns: { ...cfg.data.dns, enabled: on } })}
          />
        </Panel>
      </div>

      <FirewallRules
        rules={cfg.data?.firewall_rules ?? []}
        windows={isWindows}
        busy={act.busy}
        onAdd={(target, label) =>
          act.run(async () => {
            await rpc({ type: "FirewallAddRule", data: { rule: { id: "", target, label } } }, "FirewallRules");
            await cfg.refresh();
          })
        }
        onRemove={(id) =>
          act.run(async () => {
            await rpc({ type: "FirewallRemoveRule", data: { id } }, "FirewallRules");
            await cfg.refresh();
          })
        }
      />
    </Page>
  );
}

function FirewallRules({
  rules,
  windows,
  busy,
  onAdd,
  onRemove,
}: {
  rules: EngineConfig["firewall_rules"];
  windows: boolean;
  busy: boolean;
  onAdd: (t: AppTarget, label: string) => void;
  onRemove: (id: string) => void;
}) {
  const [kind, setKind] = useState<AppTarget["kind"]>(windows ? "executable" : "uid");
  const [value, setValue] = useState("");
  const effectiveKind = windows ? "executable" : kind === "executable" ? "uid" : kind;

  const submit = () => {
    const v = value.trim();
    if (!v) return;
    const target: AppTarget =
      effectiveKind === "uid"
        ? { kind: "uid", value: Number(v) }
        : effectiveKind === "cgroup"
          ? { kind: "cgroup", value: v }
          : { kind: "executable", value: v };
    onAdd(target, v.split(/[\\/]/).pop() ?? v);
    setValue("");
  };

  return (
    <Panel title="Application firewall">
      <p className="muted small">
        {windows
          ? "Block outbound connections for a program (Windows Filtering Platform)."
          : "Block outbound traffic per user ID or per cgroup scope (e.g. user.slice/user-1000.slice/app-firefox.scope) with nftables."}
      </p>
      <form
        className="row gap-s"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        {!windows && (
          <select value={effectiveKind} onChange={(e) => setKind(e.target.value as AppTarget["kind"])}>
            <option value="uid">User ID</option>
            <option value="cgroup">cgroup</option>
          </select>
        )}
        <input
          className="grow"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder={windows ? "C:\\Program Files\\App\\app.exe" : effectiveKind === "uid" ? "1001" : "user.slice/…/app-name.scope"}
        />
        <Button type="submit" kind="primary" disabled={busy || !value.trim()}>
          Block
        </Button>
      </form>
      {rules.length > 0 && (
        <ul className="list">
          {rules.map((r) => (
            <li key={r.id} className="list-item">
              <div className="list-main">
                <strong>{r.label}</strong>
                <div className="muted mono small">
                  {r.target.kind}: {String(r.target.value)}
                </div>
              </div>
              <Button kind="ghost" onClick={() => onRemove(r.id)} disabled={busy}>
                Unblock
              </Button>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
