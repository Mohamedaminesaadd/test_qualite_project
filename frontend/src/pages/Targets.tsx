import { useState, type FormEvent } from "react";
import { useMe } from "../App";
import { api } from "../api";
import { Badge, Button, Card, Empty, ErrorBox, Field, inputClass, KeyValue, Loading, ModeBadge, Notice, Page, StatusBadge } from "../components/ui";
import { fmtDate } from "../format";
import { useAction, useApi } from "../hooks";
import { Link } from "../router";
import type { Target } from "../types";

const CATEGORIES = ["API1:2023", "API2:2023", "API3:2023", "API4:2023", "API5:2023", "API6:2023", "API7:2023", "API8:2023", "API9:2023", "API10:2023"];
const list = (value: string) => value.split(",").map((s) => s.trim()).filter(Boolean);

function NewTarget({ onCreated }: { onCreated: () => void }) {
  const today = new Date();
  const later = new Date(today.getTime() + 30 * 86400_000);
  const [form, setForm] = useState({
    target_id: "", name: "", base_url: "http://", allowed_hosts: "", allowed_ports: "", lab_networks: "10.77.0.0/24",
    host_addresses: "", path_prefixes: "/", excluded_paths: "", allowed_methods: "GET,HEAD,OPTIONS,POST,PUT,PATCH",
    valid_from: today.toISOString().slice(0, 16), valid_until: later.toISOString().slice(0, 16),
  });
  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });
  const action = useAction(async () => {
    const hostAddresses: Record<string, string[]> = {};
    for (const pair of list(form.host_addresses)) {
      const [host, ip] = pair.split("=").map((s) => s.trim());
      if (host && ip) hostAddresses[host] = [...(hostAddresses[host] ?? []), ip];
    }
    await api("/api/v1/targets", {
      json: {
        target_id: form.target_id, name: form.name, base_url: form.base_url,
        allowed_hosts: list(form.allowed_hosts), allowed_ports: list(form.allowed_ports).map(Number),
        lab_networks: list(form.lab_networks), host_addresses: hostAddresses,
        path_prefixes: list(form.path_prefixes), excluded_paths: list(form.excluded_paths),
        allowed_methods: list(form.allowed_methods).map((m) => m.toUpperCase()),
        authorization: { valid_from: new Date(form.valid_from).toISOString(), valid_until: new Date(form.valid_until).toISOString(), allowed_categories: CATEGORIES },
      },
    });
    onCreated();
  });
  const submit = (e: FormEvent) => { e.preventDefault(); void action.run(); };
  const input = (k: keyof typeof form, label: string, hint?: string, type = "text") => (
    <Field label={label} hint={hint}><input type={type} className={inputClass} value={form[k]} onChange={set(k)} /></Field>
  );
  return (
    <Card title="Register a lab target (administrators)">
      <form onSubmit={submit} className="grid gap-3 md:grid-cols-2">
        {input("target_id", "Target id", "lowercase slug, e.g. orders-lab")}
        {input("name", "Name")}
        {input("base_url", "Base URL", "must be a lab host, e.g. http://orders.lab:8080/")}
        {input("allowed_hosts", "Allowed hosts", "comma separated lab names")}
        {input("allowed_ports", "Allowed ports", "comma separated")}
        {input("lab_networks", "Lab networks", "private CIDRs; never the platform networks")}
        {input("host_addresses", "Pinned addresses", "host=ip, comma separated (no DNS for lab hosts)")}
        {input("path_prefixes", "Path prefixes")}
        {input("excluded_paths", "Excluded paths")}
        {input("allowed_methods", "Allowed methods")}
        {input("valid_from", "Authorized from", undefined, "datetime-local")}
        {input("valid_until", "Authorized until", undefined, "datetime-local")}
        <div className="md:col-span-2 space-y-2">
          <ErrorBox error={action.error} />
          <Button type="submit" tone="primary" disabled={action.busy}>Register target</Button>
          <p className="text-xs text-zinc-500">The backend validates the scope by code (private lab networks only, no overlap with the platform networks) and records the authorization in the audit log.</p>
        </div>
      </form>
    </Card>
  );
}

function TargetCard({ t }: { t: Target }) {
  return (
    <Card title={<span className="flex flex-wrap items-center gap-2">{t.name} <span className="font-mono text-xs font-normal text-zinc-500">{t.target_id}</span></span>}
      actions={<><ModeBadge mode={t.execution_mode} /><Badge>{t.source}</Badge>{t.active ? <StatusBadge status="approved" /> : <StatusBadge status="rejected" />}</>}>
      <div className="grid gap-4 lg:grid-cols-2">
        <KeyValue rows={[
          ["Base URL", <code key="u">{t.base_url}</code>],
          ["Environment", t.environment],
          ["Path prefixes", t.path_prefixes.join(", ")],
          ["Excluded", t.excluded_paths.join(", ") || "—"],
          ["Methods", t.allowed_methods.join(", ")],
        ]} />
        <KeyValue rows={[
          ["Authorization", <code key="a">{t.authorization_id}</code>],
          ["Authorized by", t.authorized_by],
          ["Valid", `${fmtDate(t.authorized_from)} → ${fmtDate(t.authorized_until)}`],
          ["Categories", <span key="c" className="flex flex-wrap gap-1">{t.allowed_categories.map((c) => <Badge key={c}>{c.replace(":2023", "")}</Badge>)}</span>],
        ]} />
      </div>
      <div className="mt-4 border-t border-zinc-100 pt-3 text-sm">
        <div className="mb-1 font-medium text-zinc-700">Specifications ({t.specifications.length})</div>
        {t.specifications.length ? (
          <ul className="space-y-1">
            {t.specifications.map((s) => (
              <li key={s.id} className="flex flex-wrap items-center gap-2">
                <Link className="text-blue-700 hover:underline" to={`/discovery?spec=${s.id}`}>#{s.id} {s.title}</Link>
                <span className="text-xs text-zinc-500">{s.name} · {s.operation_count} operations · {fmtDate(s.imported_at)}</span>
              </li>
            ))}
          </ul>
        ) : (
          <span className="text-zinc-500">None yet — <Link className="underline" to={`/import?target=${t.target_id}`}>import one</Link>.</span>
        )}
      </div>
    </Card>
  );
}

export default function Targets() {
  const me = useMe();
  const { data, error, reload } = useApi<Target[]>("/api/v1/targets");
  const [adding, setAdding] = useState(false);
  return (
    <Page title="Target Management"
      subtitle="Only registered laboratory targets can be tested. Each has a code-validated scope (hosts, pinned addresses, ports, paths, methods) and a time-boxed authorization; the AI agents can never add or widen one."
      actions={me.is_admin && <Button onClick={() => setAdding(!adding)}>{adding ? "Close" : "Register target"}</Button>}>
      <Notice tone="blue">Lab targets come from <code>policies/lab-targets.yaml</code> (reviewed by the lab administrators). The <strong>mock-library</strong> target is simulated: scans of it never contact any system and are labelled SIMULATED.</Notice>
      {adding && <NewTarget onCreated={() => { setAdding(false); reload(); }} />}
      <ErrorBox error={error} />
      {!data && !error && <Loading />}
      {data && !data.length && <Empty>No targets registered.</Empty>}
      {data?.map((t) => <TargetCard key={t.target_id} t={t} />)}
    </Page>
  );
}
