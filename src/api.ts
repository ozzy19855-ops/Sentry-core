import { invoke } from "@tauri-apps/api/core";
import type { Request, Response, ResponseMap } from "./types";

export class ServiceError extends Error {}

/** Sends one request to the protection service and unwraps the expected response kind. */
export async function rpc<K extends keyof ResponseMap>(request: Request, expect: K): Promise<ResponseMap[K]> {
  let response: Response;
  try {
    response = await invoke<Response>("daemon", { request });
  } catch (e) {
    throw new ServiceError(String(e));
  }
  if (response.type === "Error") throw new Error(response.data.message);
  if (response.type !== expect) throw new Error(`unexpected response ${response.type}`);
  return (response as unknown as { data: ResponseMap[K] }).data;
}

export const local = <T,>(cmd: string, args?: Record<string, unknown>) => invoke<T>(cmd, args);

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
}

export function when(ts: number): string {
  const d = new Date(ts * 1000);
  const today = new Date();
  const sameDay = d.toDateString() === today.toDateString();
  return sameDay
    ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
    : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export function duration(secs: number): string {
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  return `${m}m`;
}

export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
