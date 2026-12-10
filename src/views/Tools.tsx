import { open } from "@tauri-apps/plugin-dialog";
import { useState } from "react";
import { bytes, local } from "../api";
import { useAction } from "../hooks";
import type { GeneratorOptions, ShredReport } from "../types";
import { Button, Notice, Page, Panel, Toggle } from "../ui";

export default function Tools() {
  return (
    <Page title="Tools">
      <div className="grid two">
        <Shredder />
        <Generator />
      </div>
    </Page>
  );
}

function Shredder() {
  const [paths, setPaths] = useState<string[]>([]);
  const [passes, setPasses] = useState(3);
  const [result, setResult] = useState<ShredReport | null>(null);
  const act = useAction();

  const pick = async (directory: boolean) => {
    const picked = await open({ directory, multiple: true, title: directory ? "Folders to shred" : "Files to shred" });
    if (!picked) return;
    const list = Array.isArray(picked) ? picked : [picked];
    setPaths((p) => Array.from(new Set([...p, ...list])));
  };

  const shred = () =>
    act.run(async () => {
      if (!window.confirm(`Permanently destroy ${paths.length} item(s)? This cannot be undone.`)) return;
      setResult(await local<ShredReport>("shred_paths", { paths, passes }));
      setPaths([]);
    });

  return (
    <Panel title="Secure shredder">
      <p className="muted small">
        Overwrites with cryptographic random data, then zeros, syncing to disk after every pass, before renaming and deleting. On
        SSDs and copy-on-write file systems, full-disk encryption is the only complete guarantee.
      </p>
      <div className="row gap-s">
        <Button kind="ghost" onClick={() => pick(false)}>
          Add files
        </Button>
        <Button kind="ghost" onClick={() => pick(true)}>
          Add folders
        </Button>
        <label className="row gap-s small">
          Random passes
          <select value={passes} onChange={(e) => setPasses(Number(e.target.value))}>
            {[1, 2, 3, 7].map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
        </label>
      </div>
      {paths.length > 0 && (
        <ul className="list compact">
          {paths.map((p) => (
            <li key={p} className="list-item">
              <code className="path">{p}</code>
              <button className="link" onClick={() => setPaths((x) => x.filter((y) => y !== p))}>
                Remove
              </button>
            </li>
          ))}
        </ul>
      )}
      <Button kind="danger" onClick={shred} disabled={act.busy || paths.length === 0}>
        {act.busy ? "Shredding…" : "Shred permanently"}
      </Button>
      {act.error && <Notice kind="error">{act.error}</Notice>}
      {result && (
        <Notice>
          Destroyed {result.files} files ({bytes(result.bytes)}).
          {result.errors.length > 0 && ` ${result.errors.length} errors: ${result.errors.slice(0, 3).join("; ")}`}
        </Notice>
      )}
    </Panel>
  );
}

function Generator() {
  const [opts, setOpts] = useState<GeneratorOptions>({ length: 24, lowercase: true, uppercase: true, digits: true, symbols: true, avoid_ambiguous: true });
  const [value, setValue] = useState("");
  const [copied, setCopied] = useState(false);

  const generate = async (o = opts) => setValue(await local<string>("generate_password", { options: o }));
  const update = (patch: Partial<GeneratorOptions>) => {
    const next = { ...opts, ...patch };
    setOpts(next);
    generate(next);
  };

  return (
    <Panel title="Password generator">
      <div className="generated mono">{value || "—"}</div>
      <div className="row gap-s">
        <Button kind="primary" onClick={() => generate()}>
          Generate
        </Button>
        <Button
          kind="ghost"
          disabled={!value}
          onClick={async () => {
            await navigator.clipboard.writeText(value);
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1500);
          }}
        >
          {copied ? "Copied" : "Copy"}
        </Button>
      </div>
      <label className="stack">
        Length: {opts.length}
        <input type="range" min={8} max={64} value={opts.length} onChange={(e) => update({ length: Number(e.target.value) })} />
      </label>
      <Toggle label="Lowercase" checked={opts.lowercase} onChange={(v) => update({ lowercase: v })} />
      <Toggle label="Uppercase" checked={opts.uppercase} onChange={(v) => update({ uppercase: v })} />
      <Toggle label="Digits" checked={opts.digits} onChange={(v) => update({ digits: v })} />
      <Toggle label="Symbols" checked={opts.symbols} onChange={(v) => update({ symbols: v })} />
      <Toggle label="Avoid look-alike characters" checked={opts.avoid_ambiguous} onChange={(v) => update({ avoid_ambiguous: v })} />
    </Panel>
  );
}
