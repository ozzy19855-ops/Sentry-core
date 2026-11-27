import { bytes, rpc, when } from "../api";
import { useAction, usePoll } from "../hooks";
import { Button, Empty, Notice, Page, Panel } from "../ui";

export default function Quarantine() {
  const list = usePoll(() => rpc({ type: "QuarantineList" }, "Quarantine"), 5000);
  const act = useAction();

  const restore = (id: string, path: string) =>
    act.run(async () => {
      if (!window.confirm(`Restore ${path}? It was flagged as malicious.`)) return;
      await rpc({ type: "QuarantineRestore", data: { id, destination: null } }, "Ok");
      await list.refresh();
    });

  const remove = (id: string) =>
    act.run(async () => {
      if (!window.confirm("Permanently delete this item from the vault?")) return;
      await rpc({ type: "QuarantineDelete", data: { id } }, "Ok");
      await list.refresh();
    });

  const items = list.data ?? [];
  return (
    <Page title="Quarantine">
      <p className="muted">
        Items are stripped of permissions, sealed with AES-256-GCM and removed from their original location. Restoring writes the
        original bytes back and never overwrites an existing file.
      </p>
      {act.error && <Notice kind="error">{act.error}</Notice>}
      <Panel>
        {items.length === 0 ? (
          <Empty>The quarantine vault is empty.</Empty>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Original location</th>
                <th>Reason</th>
                <th>Size</th>
                <th>Quarantined</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {items.map((q) => (
                <tr key={q.id}>
                  <td>
                    <code className="path">{q.original_path}</code>
                    <div className="muted mono small">{q.sha256}</div>
                  </td>
                  <td>{q.reason}</td>
                  <td>{bytes(q.size)}</td>
                  <td>{when(q.quarantined_at)}</td>
                  <td className="actions">
                    <Button kind="ghost" onClick={() => restore(q.id, q.original_path)} disabled={act.busy}>
                      Restore
                    </Button>
                    <Button kind="danger" onClick={() => remove(q.id)} disabled={act.busy}>
                      Delete
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </Page>
  );
}
