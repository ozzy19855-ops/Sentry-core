import { useCallback, useEffect, useState } from "react";
import { errorText, local } from "../api";
import { useAction } from "../hooks";
import type { GeneratorOptions, TotpCode, VaultEntry, VaultStatus, VaultSummary } from "../types";
import { Button, Empty, Notice, Page, Panel, Tag } from "../ui";

const BLANK: VaultEntry = { id: "", title: "", username: "", password: "", url: "", notes: "", totp: "", updated: 0 };
const GEN: GeneratorOptions = { length: 24, lowercase: true, uppercase: true, digits: true, symbols: true, avoid_ambiguous: true };

export default function Vault() {
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setStatus(await local<VaultStatus>("vault_status"));
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  if (error) return <Page title="Vault"><Notice kind="error">{error}</Notice></Page>;
  if (!status) return <Page title="Vault"><Empty>Opening vault…</Empty></Page>;
  if (!status.initialized) return <Unlock create onDone={refresh} />;
  if (!status.unlocked) return <Unlock onDone={refresh} />;
  return <Entries onLock={refresh} />;
}

function Unlock({ create, onDone }: { create?: boolean; onDone: () => void }) {
  const [master, setMaster] = useState("");
  const [confirm, setConfirm] = useState("");
  const act = useAction();

  const submit = () =>
    act.run(async () => {
      if (create && master !== confirm) throw new Error("Passwords do not match");
      await local(create ? "vault_create" : "vault_unlock", { master });
      setMaster("");
      setConfirm("");
      onDone();
    });

  return (
    <Page title="Vault">
      <Panel title={create ? "Create your vault" : "Unlock vault"}>
        <p className="muted small">
          {create
            ? "Your master password derives the encryption key (Argon2id) and is never stored. If you lose it, the vault cannot be recovered."
            : "Locked after 5 minutes of inactivity."}
        </p>
        <form
          className="stack narrow"
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <input type="password" autoFocus placeholder="Master password" value={master} onChange={(e) => setMaster(e.target.value)} />
          {create && <input type="password" placeholder="Confirm master password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />}
          <Button type="submit" kind="primary" disabled={act.busy || master.length === 0}>
            {act.busy ? "Deriving key…" : create ? "Create vault" : "Unlock"}
          </Button>
        </form>
        {act.error && <Notice kind="error">{act.error}</Notice>}
      </Panel>
    </Page>
  );
}

function Entries({ onLock }: { onLock: () => void }) {
  const [items, setItems] = useState<VaultSummary[]>([]);
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<VaultEntry | null>(null);
  const [codes, setCodes] = useState<Record<string, TotpCode>>({});
  const [copied, setCopied] = useState<string | null>(null);
  const act = useAction();

  const load = useCallback(() => act.run(async () => setItems(await local<VaultSummary[]>("vault_list"))), [act]);

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const withTotp = items.filter((i) => i.has_totp);
    if (withTotp.length === 0) return;
    const tick = async () => {
      const next: Record<string, TotpCode> = {};
      for (const i of withTotp) {
        try {
          next[i.id] = await local<TotpCode>("vault_totp", { id: i.id });
        } catch {
          /* vault locked in the background */
        }
      }
      setCodes(next);
    };
    tick();
    const id = window.setInterval(tick, 1000);
    return () => window.clearInterval(id);
  }, [items]);

  const copy = (id: string, field: string) =>
    act.run(async () => {
      await local("vault_copy", { id, field });
      setCopied(`${id}:${field}`);
      window.setTimeout(() => setCopied(null), 1500);
    });

  const edit = (id: string) => act.run(async () => setEditing(await local<VaultEntry>("vault_get", { id })));

  const lock = async () => {
    await local("vault_lock");
    onLock();
  };

  const shown = items.filter((i) => `${i.title} ${i.username} ${i.url}`.toLowerCase().includes(query.toLowerCase()));

  if (editing) {
    return (
      <Editor
        entry={editing}
        onCancel={() => setEditing(null)}
        onSaved={async () => {
          setEditing(null);
          await load();
        }}
      />
    );
  }

  return (
    <Page
      title="Vault"
      actions={
        <>
          <input placeholder="Search" value={query} onChange={(e) => setQuery(e.target.value)} />
          <Button kind="primary" onClick={() => setEditing({ ...BLANK })}>
            New login
          </Button>
          <Button kind="ghost" onClick={lock}>
            Lock
          </Button>
        </>
      }
    >
      {act.error && <Notice kind="error">{act.error}</Notice>}
      <Panel>
        {shown.length === 0 ? (
          <Empty>{items.length === 0 ? "No logins yet" : "Nothing matches"}</Empty>
        ) : (
          <ul className="list">
            {shown.map((i) => (
              <li key={i.id} className="list-item">
                <div className="list-main">
                  <strong>{i.title}</strong>
                  <div className="muted small">
                    {i.username}
                    {i.url && ` · ${i.url}`}
                  </div>
                </div>
                <div className="list-side row">
                  {codes[i.id] && (
                    <button className="totp mono" onClick={() => copy(i.id, "totp")} title="Copy code">
                      {codes[i.id].code.replace(/(\d{3})(\d{3})/, "$1 $2")}
                      <span className="totp-bar" style={{ transform: `scaleX(${codes[i.id].remaining / 30})` }} />
                    </button>
                  )}
                  <Button kind="ghost" onClick={() => copy(i.id, "username")}>
                    {copied === `${i.id}:username` ? "Copied" : "User"}
                  </Button>
                  <Button kind="ghost" onClick={() => copy(i.id, "password")}>
                    {copied === `${i.id}:password` ? "Copied" : "Password"}
                  </Button>
                  <Button kind="ghost" onClick={() => edit(i.id)}>
                    Edit
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>
      <p className="footnote">Copied secrets are wiped from the clipboard after 30 seconds.</p>
    </Page>
  );
}

function Editor({ entry, onCancel, onSaved }: { entry: VaultEntry; onCancel: () => void; onSaved: () => void }) {
  const [e, setE] = useState<VaultEntry>(entry);
  const [reveal, setReveal] = useState(false);
  const act = useAction();
  const set = (k: keyof VaultEntry, v: string) => setE((x) => ({ ...x, [k]: v }));

  const save = () =>
    act.run(async () => {
      if (!e.title.trim()) throw new Error("Title is required");
      await local("vault_save", { entry: e });
      onSaved();
    });

  const remove = () =>
    act.run(async () => {
      if (!window.confirm(`Delete ${e.title}?`)) return;
      await local("vault_delete", { id: e.id });
      onSaved();
    });

  return (
    <Page title={entry.id ? "Edit login" : "New login"}>
      <Panel>
        <form
          className="stack"
          onSubmit={(ev) => {
            ev.preventDefault();
            save();
          }}
        >
          <label>
            Title
            <input value={e.title} onChange={(x) => set("title", x.target.value)} autoFocus />
          </label>
          <label>
            Username
            <input value={e.username} onChange={(x) => set("username", x.target.value)} />
          </label>
          <label>
            Password
            <div className="row gap-s">
              <input className="grow mono" type={reveal ? "text" : "password"} value={e.password} onChange={(x) => set("password", x.target.value)} />
              <Button kind="ghost" onClick={() => setReveal(!reveal)}>
                {reveal ? "Hide" : "Show"}
              </Button>
              <Button kind="ghost" onClick={async () => set("password", await local<string>("generate_password", { options: GEN }))}>
                Generate
              </Button>
            </div>
          </label>
          <label>
            Website
            <input value={e.url} onChange={(x) => set("url", x.target.value)} />
          </label>
          <label>
            2FA secret <Tag tone="muted">base32 or otpauth:// URI</Tag>
            <input className="mono" value={e.totp} onChange={(x) => set("totp", x.target.value)} />
          </label>
          <label>
            Notes
            <textarea rows={3} value={e.notes} onChange={(x) => set("notes", x.target.value)} />
          </label>
          <div className="row gap-s">
            <Button type="submit" kind="primary" disabled={act.busy}>
              Save
            </Button>
            <Button kind="ghost" onClick={onCancel}>
              Cancel
            </Button>
            {entry.id && (
              <Button kind="danger" onClick={remove} disabled={act.busy}>
                Delete
              </Button>
            )}
          </div>
        </form>
        {act.error && <Notice kind="error">{act.error}</Notice>}
      </Panel>
    </Page>
  );
}
