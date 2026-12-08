import { useEffect, useState } from "react";
import { Loader2, Save, Send } from "lucide-react";
import type { NotificationChannel } from "@/types/appops";
import { appopsClient } from "@/api/appopsClient";
import { usePermission } from "@/hooks/useUserSession";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";

type ExternalType = "discord" | "telegram" | "email";
type FormState = Record<string, unknown> & { enabled: boolean; credential: string };

const definitions: Record<ExternalType, { label: string; credential: string; fields: Array<{ key: string; label: string; type?: string }> }> = {
  discord: { label: "Discord", credential: "Webhook URL", fields: [{ key: "username", label: "Webhook username" }] },
  telegram: { label: "Telegram", credential: "Bot token", fields: [{ key: "chatId", label: "Chat ID" }] },
  email: {
    label: "E-mail",
    credential: "SMTP password",
    fields: [
      { key: "host", label: "SMTP host" }, { key: "port", label: "Port", type: "number" },
      { key: "username", label: "Username" }, { key: "fromAddress", label: "From" }, { key: "toAddress", label: "To" },
    ],
  },
};

const initialForm = (channel: NotificationChannel | undefined): FormState => ({
  enabled: channel?.enabled ?? false,
  credential: "",
  ...((channel?.safeConfig || channel?.config || {}) as Record<string, string | boolean>),
  smtpMode: String((channel?.safeConfig || channel?.config || {}).smtpMode || ((channel?.safeConfig || channel?.config || {}).useTls === false ? "plain" : "implicit_tls")),
});

export const ExternalNotificationChannels = ({
  channels,
  working,
  run,
  reload,
}: {
  channels: NotificationChannel[];
  working: string | null;
  run: (key: string, action: () => Promise<void>) => Promise<void>;
  reload: () => Promise<void>;
}) => (
  <div className="grid gap-4 xl:grid-cols-3">
    {(["discord", "telegram", "email"] as const).map(type => (
      <ExternalChannelCard key={type} type={type} channel={channels.find(item => item.id === type)} working={working} run={run} reload={reload} />
    ))}
  </div>
);

const ExternalChannelCard = ({ type, channel, working, run, reload }: {
  type: ExternalType;
  channel?: NotificationChannel;
  working: string | null;
  run: (key: string, action: () => Promise<void>) => Promise<void>;
  reload: () => Promise<void>;
}) => {
  const definition = definitions[type];
  const unlocked = usePermission("notifications.manage");
  const [form, setForm] = useState<FormState>(() => initialForm(channel));
  useEffect(() => setForm(initialForm(channel)), [channel]);
  const update = (key: string, value: string | boolean) => setForm(current => ({ ...current, [key]: value }));
  const busy = working === `${type}-save` || working === `${type}-test`;
  const idPrefix = `notification-${type}`;

  const save = () => run(`${type}-save`, async () => {
    const config = Object.fromEntries(Object.entries(form).filter(([key]) => !["enabled", "credential"].includes(key)));
    await appopsClient.updateNotificationChannel(type, {
      type,
      enabled: Boolean(form.enabled),
      config,
      ...(String(form.credential || "").trim() ? { token: String(form.credential).trim() } : {}),
    } as Partial<NotificationChannel> & { token?: string });
    await reload();
  });
  const test = () => run(`${type}-test`, async () => {
    await appopsClient.testNotificationChannel(type);
    await reload();
  });

  return (
    <Card className="border-slate-800 bg-slate-900/50">
      <CardHeader>
        <div className="flex items-start justify-between gap-3">
          <div><Badge>{channel?.status || "missing_config"}</Badge><CardTitle className="mt-3 text-lg text-slate-100">{definition.label}</CardTitle></div>
          <Switch aria-label={`${definition.label} inschakelen`} checked={Boolean(form.enabled)} onCheckedChange={value => update("enabled", value)} disabled={!unlocked} />
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {definition.fields.map(field => (
          <div key={field.key} className="space-y-1.5"><Label htmlFor={`${idPrefix}-${field.key}`}>{field.label}</Label><Input id={`${idPrefix}-${field.key}`} type={field.type} value={String(form[field.key] ?? "")} onChange={event => update(field.key, event.target.value)} disabled={!unlocked} className="border-slate-800 bg-slate-950" /></div>
        ))}
        {type === "email" ? (
          <div className="space-y-1.5">
            <Label htmlFor={`${idPrefix}-smtpMode`}>SMTP beveiliging</Label>
            <select id={`${idPrefix}-smtpMode`} value={String(form.smtpMode || "implicit_tls")} onChange={event => update("smtpMode", event.target.value)} disabled={!unlocked} className="h-10 w-full rounded-md border border-slate-800 bg-slate-950 px-3 text-sm text-slate-100 disabled:opacity-50">
              <option value="implicit_tls">Implicit TLS (meestal 465)</option>
              <option value="starttls">STARTTLS (meestal 587)</option>
              <option value="plain">Plain (alleen vertrouwd netwerk)</option>
            </select>
          </div>
        ) : null}
        <div className="space-y-1.5"><Label htmlFor={`${idPrefix}-credential`}>{definition.credential}</Label><Input id={`${idPrefix}-credential`} type="password" value={String(form.credential || "")} onChange={event => update("credential", event.target.value)} placeholder={channel?.hasSecret ? "Nieuwe waarde optioneel" : definition.credential} disabled={!unlocked} className="border-slate-800 bg-slate-950" /></div>
        <p className="text-xs text-slate-500">Credential blijft write-only. Laatste test: {channel?.lastTestAt ? new Date(channel.lastTestAt).toLocaleString() : "nog niet"}.</p>
        <div className="flex gap-2 pt-2">
          <Button size="sm" onClick={save} disabled={!unlocked || busy}><Save className="mr-2 h-4 w-4" />Opslaan</Button>
          <Button size="sm" variant="outline" onClick={test} disabled={!unlocked || busy || !channel?.enabled || !channel?.hasSecret}>{busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Send className="mr-2 h-4 w-4" />}Test</Button>
        </div>
      </CardContent>
    </Card>
  );
};
