import { useId, useRef, useState } from "react";
import { definePluginApp, type PluginPendingInteractionProps } from "@get-bb/plugin-sdk/app";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { grantHourOptions, initialGrantHours } from "@/lib/grant-duration";

export function BitwardenUnlock({ interaction, submit, cancel }: PluginPendingInteractionProps) {
  const id = useId();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const locked = useRef(false);
  const payload = (interaction.payload || {}) as unknown as { reason?: string };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (locked.current || !password || busy) return;
    locked.current = true;
    setBusy(true);
    setError("");
    const pass = password;
    setPassword("");
    try {
      await submit({ password: pass });
    } catch {
      setError("Unlock request failed or expired. Please try again.");
      setBusy(false);
      locked.current = false;
    }
  };

  const handleCancel = async () => {
    if (locked.current && !error) return;
    locked.current = true;
    setPassword("");
    setBusy(true);
    try {
      await cancel();
    } catch {
      setError("Request was already closed.");
    }
  };

  return (
    <form className="space-y-4 p-4 text-sm" autoComplete="off" onSubmit={handleSubmit}>
      <div className="space-y-1">
        <p className="font-semibold text-base">Unlock Bitwarden Vault</p>
        <p className="text-muted-foreground">{payload.reason || "Unlock required to access credentials."}</p>
      </div>

      <div className="space-y-1.5">
        <label className="block text-xs font-medium" htmlFor={`${id}-master-password`}>
          Master Password
        </label>
        <Input
          id={`${id}-master-password`}
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="Enter master password..."
          required
          disabled={busy}
          autoComplete="current-password"
          autoFocus
        />
      </div>

      <p className="text-xs text-muted-foreground">
        Your master password is sent directly to the local Bitwarden CLI on this machine. It is never logged, saved to disk, or exposed to the agent.
      </p>

      {error && <p className="text-xs text-destructive font-medium" role="alert">{error}</p>}

      <div className="flex gap-2 pt-1">
        <Button type="submit" disabled={busy || !password}>
          {busy ? "Unlocking..." : "Unlock Vault"}
        </Button>
        <Button type="button" variant="outline" onClick={handleCancel} disabled={busy}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

interface ItemSummary {
  id: string;
  name: string;
  username?: string;
  type?: string;
  subtitle?: string;
}

export function BitwardenSelectLogin({ interaction, submit, cancel }: PluginPendingInteractionProps) {
  const payload = (interaction.payload || {}) as unknown as {
    threadId?: string;
    action?: "append-note" | "update-item";
    origin?: string;
    target?: string;
    purpose: string;
    items: ItemSummary[];
  };
  const appendingNote = payload.action === "append-note";
  const updatingItem = payload.action === "update-item";
  const items = Array.isArray(payload.items) ? payload.items : [];
  const [selectedId, setSelectedId] = useState<string>(items[0]?.id || "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const locked = useRef(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (locked.current || !selectedId || busy) return;
    locked.current = true;
    setBusy(true);
    setError("");
    try {
      await submit({ selectedItemId: selectedId });
    } catch {
      setError("Sharing failed or the request expired.");
      setBusy(false);
      locked.current = false;
    }
  };

  const handleCancel = async () => {
    if (locked.current && !error) return;
    locked.current = true;
    setBusy(true);
    try {
      await cancel();
    } catch {
      setError("Request was already closed.");
    }
  };

  return (
    <form className="space-y-4 p-4 text-sm" autoComplete="off" onSubmit={handleSubmit}>
      <div className="space-y-1">
        <p className="font-semibold text-base">{updatingItem ? "Approve Bitwarden Item Update" : appendingNote ? "Approve Bitwarden Note Update" : "Approve Bitwarden Item Share"}</p>
        {payload.threadId && (
          <p className="text-muted-foreground">
            Requested by thread <strong className="text-foreground">{payload.threadId}</strong>
          </p>
        )}
        <p className="text-muted-foreground">
          Target: <strong className="text-foreground">{payload.target || payload.origin || "Vault Item"}</strong>
        </p>
        <p className="text-muted-foreground">Purpose: {payload.purpose}</p>
        {updatingItem && (
          <p className="text-muted-foreground">
            The agent replaces this login item's TOTP, hidden custom field, and notes. Secret values are not shown here or shared with you.
          </p>
        )}
        {appendingNote && (
          <p className="text-muted-foreground">
            The agent adds text below the chosen item's notes. Nothing in the vault is shared with the agent.
          </p>
        )}
      </div>

      <div className="space-y-2">
        <label className="block text-xs font-medium">{updatingItem ? "Select the login item to update" : appendingNote ? "Select the item to add the note to" : "Select Bitwarden item to share"}</label>
        <div className="space-y-2 max-h-56 overflow-y-auto rounded-md border p-2">
          {items.length === 0 ? (
            <p className="text-xs text-muted-foreground">No matching items found in vault.</p>
          ) : (
            items.map((item) => (
              <label
                key={item.id}
                className={`flex items-center gap-3 p-2 rounded cursor-pointer transition-colors ${
                  selectedId === item.id ? "bg-accent text-accent-foreground" : "hover:bg-muted"
                }`}
              >
                <input
                  type="radio"
                  name="bitwarden-item"
                  value={item.id}
                  checked={selectedId === item.id}
                  disabled={busy}
                  onChange={() => setSelectedId(item.id)}
                  className="accent-primary"
                />
                <div className="min-w-0 flex-1 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="font-medium truncate">{item.name}</span>
                    {item.type && (
                      <span className="text-[10px] font-semibold uppercase px-1.5 py-0.5 rounded bg-muted-foreground/15 text-muted-foreground">
                        {item.type}
                      </span>
                    )}
                  </div>
                  <div className="text-muted-foreground truncate">{item.subtitle || item.username || "(No details)"}</div>
                </div>
              </label>
            ))
          )}
        </div>
      </div>

      {error && <p className="text-xs text-destructive font-medium" role="alert">{error}</p>}

      <div className="flex gap-2 pt-1">
        <Button type="submit" disabled={busy || !selectedId}>
          {busy ? (updatingItem ? "Saving..." : appendingNote ? "Saving..." : "Sharing...") : updatingItem ? "Update this login item" : appendingNote ? "Add note to this item" : "Share this item once"}
        </Button>
        <Button type="button" variant="outline" onClick={handleCancel} disabled={busy}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

export const BitwardenSelectItem = BitwardenSelectLogin;

export function BitwardenGrantAccess({ interaction, submit, cancel }: PluginPendingInteractionProps) {
  const payload = (interaction.payload || {}) as unknown as {
    threadId: string;
    purpose: string;
    hours: number;
    maxHours: number;
  };
  const requestedHours = initialGrantHours(payload.hours, Number(payload.maxHours) || 24);
  const options = grantHourOptions(requestedHours);
  // Starts on the requested duration; only a click on a shorter option changes it.
  const [hours, setHours] = useState<number>(requestedHours);
  const [changedByUser, setChangedByUser] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const locked = useRef(false);
  const groupName = useId();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (locked.current || busy) return;
    locked.current = true;
    setBusy(true);
    setError("");
    try {
      await submit({ approved: true, hours, changedByUser });
    } catch {
      setError("Grant failed or request expired.");
      setBusy(false);
      locked.current = false;
    }
  };
  const handleCancel = async () => {
    if (locked.current && !error) return;
    locked.current = true;
    setBusy(true);
    try {
      await cancel();
    } catch {
      setError("Request was already closed.");
    }
  };

  return (
    <form className="space-y-4 p-4 text-sm" autoComplete="off" onSubmit={handleSubmit}>
      <div className="space-y-1">
        <p className="font-semibold text-base">Grant Blanket Bitwarden Access</p>
        <p className="text-muted-foreground">
          The agent in thread <strong className="text-foreground">{payload.threadId}</strong> is asking to read and create
          vault items without a per-item approval card.
        </p>
        <p className="text-muted-foreground">Purpose: {payload.purpose}</p>
      </div>

      <fieldset className="space-y-2 rounded-md border p-3 bg-muted/30 text-xs" disabled={busy}>
        <legend className="px-1 text-muted-foreground">
          Duration: requested {requestedHours} hour{requestedHours === 1 ? "" : "s"} (you can shorten it)
        </legend>
        <div className="flex flex-wrap gap-2" role="radiogroup">
          {options.map((h) => (
            <label key={h} className="flex items-center gap-1 rounded border bg-background px-2 py-1 cursor-pointer">
              <input
                type="radio"
                name={groupName}
                value={h}
                checked={hours === h}
                onChange={() => {
                  setHours(h);
                  setChangedByUser(h !== requestedHours);
                }}
              />
              {h}h{h === requestedHours ? " (requested)" : ""}
            </label>
          ))}
        </div>
        <p className="text-muted-foreground">
          Only this thread is covered. Every disclosure is logged to ~/.bb/logs/bitwarden-broker-audit.jsonl.
          End it any time with <code>bb bitwarden revoke</code> or <code>bb bitwarden lock</code>.
        </p>
      </fieldset>

      {error && <p className="text-xs text-destructive font-medium" role="alert">{error}</p>}

      <div className="flex gap-2 pt-1">
        <Button type="submit" disabled={busy}>
          {busy ? "Granting..." : `Grant for ${hours}h`}
        </Button>
        <Button type="button" variant="outline" onClick={handleCancel} disabled={busy}>
          Deny
        </Button>
      </div>
    </form>
  );
}

export default definePluginApp((app) => {
  app.slots.pendingInteraction({ id: "bitwarden-unlock", component: BitwardenUnlock });
  app.slots.pendingInteraction({ id: "bitwarden-select-login", component: BitwardenSelectLogin });
  app.slots.pendingInteraction({ id: "bitwarden-select-item", component: BitwardenSelectItem });
  app.slots.pendingInteraction({ id: "bitwarden-grant", component: BitwardenGrantAccess });
});
