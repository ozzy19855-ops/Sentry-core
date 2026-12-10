import type { VpnStatus } from "./types";
import { Dot, type Tone } from "./ui";

interface Hops {
  device: Tone;
  gate: Tone;
  tunnel: Tone;
  wire: Tone;
  exit: Tone;
}

function hops(v: VpnStatus): Hops {
  switch (v.state) {
    case "connected":
      return { device: "ok", gate: "ok", tunnel: "ok", wire: "ok", exit: "ok" };
    case "connecting":
      return { device: "warn", gate: "warn", tunnel: "warn", wire: "warn", exit: "off" };
    case "dropped": {
      const gate: Tone = v.kill_switch_engaged ? "bad" : "warn";
      return { device: gate, gate, tunnel: "bad", wire: "bad", exit: "bad" };
    }
    default:
      return { device: "off", gate: "off", tunnel: "off", wire: "off", exit: "off" };
  }
}

function gateLabel(v: VpnStatus): string {
  if (v.state === "dropped" && v.kill_switch_engaged) return "Traffic blocked";
  return v.kill_switch_engaged ? "Kill switch armed" : "Kill switch off";
}

function handshake(v: VpnStatus): string {
  if (v.mode !== "speed" || v.state !== "connected") return "";
  return v.last_handshake_secs === null ? "Handshake pending" : `Handshake ${v.last_handshake_secs}s ago`;
}

export default function TunnelRoute({ v }: { v: VpnStatus }) {
  const h = hops(v);
  const blocked = v.state === "dropped" && v.kill_switch_engaged;
  return (
    <div className="route" role="img" aria-label={`Tunnel route: ${v.state}`}>
      <div className="route-node">
        <div className="route-head">
          <Dot tone={h.device} />
          Device
        </div>
        <div className="route-value">This computer</div>
        <div className="route-sub">{v.webrtc_shield_engaged ? "WebRTC blocked" : "WebRTC open"}</div>
      </div>

      <div className={`route-link route-${h.gate}`}>
        <div className="route-wire">
          <span className="route-line" />
          <span className={blocked ? "route-gate is-blocked" : "route-gate"}>{gateLabel(v)}</span>
          <span className="route-line" />
        </div>
      </div>

      <div className="route-node">
        <div className="route-head">
          <Dot tone={h.tunnel} />
          Tunnel
        </div>
        <div className="route-value">{v.interface ?? "sentry0"}</div>
        <div className="route-sub">{v.addresses.length > 0 ? v.addresses.join(", ") : "No address"}</div>
      </div>

      <div className={`route-link route-${h.wire}`}>
        <div className="route-wire">
          <span className="route-line" />
          {v.protocol && <span className="route-gate">{v.protocol}</span>}
          <span className="route-line" />
        </div>
        <div className="route-note">{handshake(v)}</div>
      </div>

      <div className="route-node">
        <div className="route-head">
          <Dot tone={h.exit} />
          Exit server
        </div>
        <div className="route-value">{v.profile ?? "No exit server"}</div>
        <div className="route-sub">{v.endpoint ?? "Not connected"}</div>
      </div>
    </div>
  );
}
