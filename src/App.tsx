import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { rpc } from "./api";
import { usePoll } from "./hooks";
import { Dot, Notice } from "./ui";
import Overview from "./views/Overview";
import Threats from "./views/Threats";
import Quarantine from "./views/Quarantine";
import Network from "./views/Network";
import Privacy from "./views/Privacy";
import SystemView from "./views/System";
import Vault from "./views/Vault";
import Tools from "./views/Tools";
import Settings from "./views/Settings";

const NAV = [
  ["overview", "Overview"],
  ["threats", "Threats"],
  ["quarantine", "Quarantine"],
  ["network", "Network"],
  ["privacy", "Privacy"],
  ["system", "System"],
  ["vault", "Vault"],
  ["tools", "Tools"],
  ["settings", "Settings"],
] as const;

export type View = (typeof NAV)[number][0];
export type Theme = "light" | "dark" | "system";

interface ClipboardAlert {
  wallet: string;
  original: string;
  replacement: string;
}

function applyTheme(theme: Theme) {
  const dark = theme === "dark" || (theme === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}

export default function App() {
  const [view, setView] = useState<View>("overview");
  const [theme, setTheme] = useState<Theme>(() => (localStorage.getItem("theme") as Theme) || "system");
  const [clip, setClip] = useState<ClipboardAlert | null>(null);
  const ping = usePoll(() => rpc({ type: "Status" }, "Status"), 3000);

  useEffect(() => {
    applyTheme(theme);
    try {
      localStorage.setItem("theme", theme);
    } catch {
      /* storage unavailable: keep the in-memory choice */
    }
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => applyTheme(theme);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, [theme]);

  useEffect(() => {
    const unlisten = listen<ClipboardAlert>("clipboard-alert", (e) => setClip(e.payload));
    return () => {
      unlisten.then((f) => f());
    };
  }, []);

  const online = ping.data !== null && ping.error === null;
  const threats = ping.data?.threats_blocked ?? 0;

  return (
    <div className="shell">
      <aside className="nav">
        <div className="brand">
          <span className="brand-mark" aria-hidden />
          SentryCore
        </div>
        <nav>
          {NAV.map(([id, label]) => (
            <button key={id} className={view === id ? "nav-item is-active" : "nav-item"} onClick={() => setView(id)}>
              {label}
              {id === "threats" && threats > 0 && <span className="nav-count">{threats}</span>}
            </button>
          ))}
        </nav>
        <div className={`service ${online ? "is-online" : "is-offline"}`}>
          <Dot tone={!online ? "off" : ping.data?.shadow_mode ? "warn" : "ok"} />
          {online ? (ping.data?.shadow_mode ? "Shadow mode" : "Protected") : "Service offline"}
        </div>
      </aside>
      <main className="main">
        {clip && (
          <Notice kind="alert">
            <strong>Clipboard hijack blocked.</strong> A {clip.wallet} address you copied was swapped for{" "}
            <code>{clip.replacement}</code>. Your original address <code>{clip.original}</code> has been put back.
            <button className="link" onClick={() => setClip(null)}>
              Dismiss
            </button>
          </Notice>
        )}
        {!online && view !== "vault" && view !== "tools" && (
          <Notice kind="error">
            The protection service is not reachable{ping.error ? `: ${ping.error}` : "."} On Linux, make sure{" "}
            <code>sentry-core.service</code> is running and your user is in the <code>sentry</code> group.
          </Notice>
        )}
        {view === "overview" && <Overview status={ping.data} onNavigate={setView} />}
        {view === "threats" && <Threats />}
        {view === "quarantine" && <Quarantine />}
        {view === "network" && <Network />}
        {view === "privacy" && <Privacy />}
        {view === "system" && <SystemView />}
        {view === "vault" && <Vault />}
        {view === "tools" && <Tools />}
        {view === "settings" && <Settings theme={theme} onTheme={setTheme} />}
      </main>
    </div>
  );
}
