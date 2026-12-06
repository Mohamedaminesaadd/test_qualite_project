import { useMemo, useState, type FormEvent, type ReactNode } from "react";
import { api, enc } from "../api";
import { Icon } from "../components/icons";
import { Drawer, useToast } from "../components/overlay";
import {
  Badge, Button, CategoryBadge, Chip, cx, Empty, ErrorBox, Field, inputClass, KeyValue, LinkButton, Loading, ModeBadge, Mono, Notice, OWASP, Page, SearchInput, Segmented, Skeleton,
} from "../components/ui";
import { useMe } from "../context";
import { fmtDateLong, fmtRelative, plural } from "../format";
import { useAction, useApi } from "../hooks";
import { Link, setQuery, useLocation } from "../router";
import type { Target } from "../types";

const CATEGORIES = Object.keys(OWASP);
const list = (value: string) => value.split(",").map((s) => s.trim()).filter(Boolean);
const SLUG = /^[a-z0-9][a-z0-9_-]{1,63}$/;

function authState(t: Target): { label: string; tone: "green" | "amber" | "red" | "gray" } {
  const now = Date.now();
  if (!t.active) return { label: "Inactive", tone: "gray" };
  if (now < new Date(t.authorized_from).getTime()) return { label: "Not yet authorized", tone: "amber" };
  if (now > new Date(t.authorized_until).getTime()) return { label: "Authorization expired", tone: "red" };
  return { label: "Authorized", tone: "green" };
}

function AuthWindow({ t }: { t: Target }) {
  const from = new Date(t.authorized_from).getTime(), until = new Date(t.authorized_until).getTime(), now = Date.now();
  const pct = Math.min(100, Math.max(0, ((now - from) / Math.max(1, until - from)) * 100));
  const state = authState(t);
  return (
    <div>
      <div className="flex items-center justify-between text-[12px] text-fg-subtle">
        <span>Authorization window</span>
        <span className={cx(state.tone === "red" && "text-danger", state.tone === "amber" && "text-warning")}>
          {now > until ? `ended ${fmtRelative(t.authorized_until)}` : `ends ${fmtRelative(t.authorized_until)}`}
        </span>
      </div>
      <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-fg/[0.08]" aria-hidden>
        <div className={cx("h-full rounded-full", state.tone === "red" ? "bg-danger" : state.tone === "amber" ? "bg-warning" : "bg-accent-fg")} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

function TargetCard({ t, onOpen }: { t: Target; onOpen: () => void }) {
  const me = useMe();
  const state = authState(t);
  return (
    <article className="flex flex-col rounded-2xl border border-line bg-surface p-5 shadow-card transition hover:border-line-strong">
      <div className="flex items-start gap-3">
        <span className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-purple/12 text-purple"><Icon name="target" className="size-5" /></span>
        <div className="min-w-0 flex-1">
          <h3 className="truncate text-[16px] font-semibold text-fg">{t.name}</h3>
          <Mono className="text-fg-subtle">{t.target_id}</Mono>
        </div>
        <ModeBadge mode={t.execution_mode} />
      </div>
      <div className="mt-4 flex flex-wrap gap-1.5">
        <Badge tone={state.tone}>{state.label}</Badge>
        <Badge>{t.environment}</Badge>
        <Badge>{plural(t.allowed_categories.length, "category", "categories")}</Badge>
        <Badge tone={t.specifications.length ? "cyan" : "gray"}>{plural(t.specifications.length, "specification")}</Badge>
      </div>
      <div className="mt-3 truncate font-mono text-[12.5px] text-fg-muted" title={t.base_url}>{t.base_url}</div>
      <div className="mt-4"><AuthWindow t={t} /></div>
      <div className="mt-5 flex flex-wrap gap-2 border-t border-line pt-4">
        <Button size="sm" icon="eye" onClick={onOpen}>Details</Button>
        {me.can_start_scans && <LinkButton size="sm" icon="upload" to={`/specifications/import?target=${enc(t.target_id)}`}>Import spec</LinkButton>}
        {me.can_start_scans && t.active && t.specifications.length > 0 && <LinkButton size="sm" tone="primary" icon="radar" to={`/scans/new?target=${enc(t.target_id)}`}>New scan</LinkButton>}
      </div>
    </article>
  );
}

function TargetDetails({ t }: { t: Target }) {
  const me = useMe();
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap gap-2"><ModeBadge mode={t.execution_mode} /><Badge tone={authState(t).tone}>{authState(t).label}</Badge><Badge>source: {t.source}</Badge></div>
      {t.execution_mode === "simulated" && <Notice tone="red" title="Simulated target">Scans of this target never contact any system and are labelled SIMULATED.</Notice>}
      <section>
        <h3 className="mb-2 text-[13px] font-semibold text-fg">Scope</h3>
        <KeyValue rows={[
          ["Base URL", <Mono key="u">{t.base_url}</Mono>],
          ["Environment", t.environment],
          ["Path prefixes", t.path_prefixes.join(", ") || "—"],
          ["Excluded paths", t.excluded_paths.join(", ") || "—"],
          ["Methods", <span key="m" className="flex flex-wrap gap-1">{t.allowed_methods.map((m) => <Badge key={m}>{m}</Badge>)}</span>],
        ]} />
      </section>
      <section>
        <h3 className="mb-2 text-[13px] font-semibold text-fg">Authorization</h3>
        <KeyValue rows={[
          ["Authorization id", <Mono key="a">{t.authorization_id}</Mono>],
          ["Authorized by", t.authorized_by],
          ["From", fmtDateLong(t.authorized_from)],
          ["Until", fmtDateLong(t.authorized_until)],
          ["Registered", `${fmtDateLong(t.created_at)} by ${t.created_by}`],
        ]} />
        <div className="mt-3"><AuthWindow t={t} /></div>
      </section>
      <section>
        <h3 className="mb-2 text-[13px] font-semibold text-fg">Authorized OWASP API categories</h3>
        <div className="flex flex-wrap gap-1.5">{t.allowed_categories.map((c) => <CategoryBadge key={c} category={c} long />)}</div>
      </section>
      <section>
        <div className="mb-2 flex items-center justify-between">
          <h3 className="text-[13px] font-semibold text-fg">Specifications ({t.specifications.length})</h3>
          {me.can_start_scans && <LinkButton size="sm" icon="upload" to={`/specifications/import?target=${enc(t.target_id)}`}>Import</LinkButton>}
        </div>
        {t.specifications.length ? (
          <ul className="divide-y divide-line rounded-2xl border border-line">
            {t.specifications.map((s) => (
              <li key={s.id}>
                <Link to={`/specifications?spec=${s.id}`} className="flex items-center gap-3 px-4 py-3 hover:bg-fg/[0.03]">
                  <Icon name="file" className="size-4 text-fg-subtle" />
                  <span className="min-w-0 flex-1"><span className="block truncate text-sm font-medium text-fg">#{s.id} {s.title}</span>
                    <span className="block text-[12px] text-fg-subtle">{s.name} · {plural(s.operation_count, "operation")} · {fmtDateLong(s.imported_at)}</span></span>
                  <Icon name="chevronRight" className="size-4 text-fg-subtle" />
                </Link>
              </li>
            ))}
          </ul>
        ) : <Empty icon="file">No specification imported yet.</Empty>}
      </section>
      {me.can_start_scans && t.active && t.specifications.length > 0 && (
        <LinkButton tone="primary" icon="radar" to={`/scans/new?target=${enc(t.target_id)}`} className="w-full">Start a scan of {t.name}</LinkButton>
      )}
    </div>
  );
}

function FormSection({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <fieldset className="space-y-3 rounded-2xl border border-line p-4">
      <legend className="px-1 text-[13px] font-semibold text-fg">{title}</legend>
      {hint && <p className="-mt-1 text-[12.5px] text-fg-subtle">{hint}</p>}
      {children}
    </fieldset>
  );
}

function RegisterTarget({ onCreated }: { onCreated: (t: Target) => void }) {
  const today = new Date();
  const later = new Date(today.getTime() + 30 * 86400_000);
  const local = (d: Date) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  const [form, setForm] = useState({
    target_id: "", name: "", base_url: "http://", allowed_hosts: "", allowed_ports: "", lab_networks: "10.77.0.0/24",
    host_addresses: "", path_prefixes: "/", excluded_paths: "", allowed_methods: "GET,HEAD,OPTIONS,POST,PUT,PATCH",
    valid_from: local(today), valid_until: local(later),
  });
  const [categories, setCategories] = useState<string[]>(CATEGORIES);
  const [touched, setTouched] = useState(false);
  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });

  const problems: Partial<Record<keyof typeof form | "categories", string>> = {};
  if (!SLUG.test(form.target_id)) problems.target_id = "2–64 characters: lowercase letters, digits, dash or underscore, starting with a letter or digit.";
  if (form.name.trim().length < 2) problems.name = "At least 2 characters.";
  if (!list(form.allowed_hosts).length) problems.allowed_hosts = "At least one host.";
  if (!list(form.allowed_ports).length || list(form.allowed_ports).some((p) => !/^\d+$/.test(p))) problems.allowed_ports = "At least one port, numbers only.";
  if (!list(form.lab_networks).length) problems.lab_networks = "At least one private CIDR.";
  if (new Date(form.valid_until) <= new Date(form.valid_from)) problems.valid_until = "Must be after the start.";
  if (!categories.length) problems.categories = "Select at least one category.";
  const valid = Object.keys(problems).length === 0;

  const action = useAction(async () => {
    const hostAddresses: Record<string, string[]> = {};
    for (const pair of list(form.host_addresses)) {
      const [host, ip] = pair.split("=").map((s) => s.trim());
      if (host && ip) hostAddresses[host] = [...(hostAddresses[host] ?? []), ip];
    }
    const created = await api<Target>("/api/v1/targets", {
      json: {
        target_id: form.target_id, name: form.name, base_url: form.base_url,
        allowed_hosts: list(form.allowed_hosts), allowed_ports: list(form.allowed_ports).map(Number),
        lab_networks: list(form.lab_networks), host_addresses: hostAddresses,
        path_prefixes: list(form.path_prefixes), excluded_paths: list(form.excluded_paths),
        allowed_methods: list(form.allowed_methods).map((m) => m.toUpperCase()),
        authorization: { valid_from: new Date(form.valid_from).toISOString(), valid_until: new Date(form.valid_until).toISOString(), allowed_categories: categories },
      },
    });
    onCreated(created);
  });
  const submit = (e: FormEvent) => { e.preventDefault(); setTouched(true); if (valid) void action.run(); };
  const err = (k: keyof typeof problems) => (touched ? problems[k] : undefined);
  const input = (k: keyof typeof form, label: string, hint?: string, type = "text", placeholder?: string) => (
    <Field label={label} hint={hint} error={err(k)}>
      <input type={type} className={cx(inputClass, err(k) && "border-danger")} value={form[k]} onChange={set(k)} placeholder={placeholder} spellCheck={false} />
    </Field>
  );

  return (
    <form onSubmit={submit} className="space-y-4">
      <Notice tone="blue">The backend validates the scope by code (private lab networks only, no overlap with the platform networks) and records the authorization in the audit log. The AI agents can never add or widen a target.</Notice>
      <FormSection title="Identity">
        <div className="grid gap-3 sm:grid-cols-2">
          {input("target_id", "Target id", "e.g. orders-lab", "text", "orders-lab")}
          {input("name", "Name", undefined, "text", "Orders lab")}
        </div>
        {input("base_url", "Base URL", "Must be a lab host, e.g. http://orders.lab:8080/")}
      </FormSection>
      <FormSection title="Network scope" hint="Comma-separated values. Lab hosts are pinned to addresses: no DNS.">
        <div className="grid gap-3 sm:grid-cols-2">
          {input("allowed_hosts", "Allowed hosts", "Lab host names")}
          {input("allowed_ports", "Allowed ports", "e.g. 8080")}
        </div>
        {input("lab_networks", "Lab networks", "Private CIDRs; never the platform networks")}
        {input("host_addresses", "Pinned addresses", "host=ip pairs, e.g. orders.lab=10.77.0.20")}
      </FormSection>
      <FormSection title="Paths and methods">
        <div className="grid gap-3 sm:grid-cols-2">
          {input("path_prefixes", "Path prefixes")}
          {input("excluded_paths", "Excluded paths")}
        </div>
        {input("allowed_methods", "Allowed methods")}
      </FormSection>
      <FormSection title="Authorization window">
        <div className="grid gap-3 sm:grid-cols-2">
          {input("valid_from", "Authorized from", undefined, "datetime-local")}
          {input("valid_until", "Authorized until", undefined, "datetime-local")}
        </div>
        <div>
          <div className="mb-1.5 flex items-center justify-between text-[13px] font-medium text-fg">
            Authorized OWASP API categories
            <button type="button" className="text-[12.5px] font-medium text-accent-fg" onClick={() => setCategories(categories.length === CATEGORIES.length ? [] : CATEGORIES)}>
              {categories.length === CATEGORIES.length ? "Clear" : "Select all"}
            </button>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {CATEGORIES.map((c) => (
              <Chip key={c} active={categories.includes(c)} onClick={() => setCategories(categories.includes(c) ? categories.filter((x) => x !== c) : [...categories, c])}>
                <span title={OWASP[c]}>{c.replace(":2023", "")}</span>
              </Chip>
            ))}
          </div>
          {err("categories") && <p className="mt-1 text-xs text-danger">{err("categories")}</p>}
        </div>
      </FormSection>
      <ErrorBox error={action.error} />
      <div className="flex justify-end gap-2">
        <Button type="submit" tone="primary" icon="check" busy={action.busy}>Register target</Button>
      </div>
    </form>
  );
}

export default function Targets() {
  const me = useMe();
  const toast = useToast();
  const { query } = useLocation();
  const { data, error, reload } = useApi<Target[]>("/api/v1/targets");
  const [search, setSearch] = useState("");
  const [mode, setMode] = useState<"all" | "lab" | "simulated">("all");
  const [registering, setRegistering] = useState(query.get("register") === "1" && me.is_admin);
  const openId = query.get("target");
  const open = data?.find((t) => t.target_id === openId) ?? null;

  const shown = useMemo(() => (data ?? []).filter((t) =>
    (mode === "all" || t.execution_mode === mode) &&
    (!search || `${t.name} ${t.target_id} ${t.base_url}`.toLowerCase().includes(search.toLowerCase()))), [data, search, mode]);

  return (
    <Page title="Targets"
      subtitle="Only registered laboratory targets can be tested. Each one has a code-validated scope and a time-boxed authorization."
      actions={me.is_admin && <Button tone="primary" icon="plus" onClick={() => setRegistering(true)}>Register target</Button>}>
      <Notice tone="blue">Lab targets come from <code>policies/lab-targets.yaml</code>, reviewed by the lab administrators. The <strong>mock-library</strong> target is simulated: its scans never contact any system and are labelled SIMULATED.</Notice>

      <div className="flex flex-wrap items-center gap-3">
        <SearchInput value={search} onChange={setSearch} placeholder="Search targets" className="w-full sm:w-72" />
        <Segmented label="Execution mode" value={mode} onChange={setMode} options={[
          { value: "all", label: "All", count: data?.length },
          { value: "lab", label: "Lab", count: data?.filter((t) => t.execution_mode === "lab").length },
          { value: "simulated", label: "Simulated", count: data?.filter((t) => t.execution_mode === "simulated").length },
        ]} />
      </div>

      {error && <ErrorBox error={error} onRetry={reload} />}
      {!data && !error && <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-64 rounded-2xl" />)}</div>}
      {data && !data.length && <Empty icon="target" title="No targets registered">{me.is_admin ? "Register a lab target to start." : "An administrator registers lab targets."}</Empty>}
      {data && data.length > 0 && !shown.length && <Empty icon="search">No target matches these filters.</Empty>}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {shown.map((t) => <TargetCard key={t.target_id} t={t} onOpen={() => setQuery("target", t.target_id)} />)}
      </div>

      <Drawer open={Boolean(open)} onClose={() => setQuery("target", null)} title={open?.name ?? ""} subtitle={open && <Mono className="text-fg-subtle">{open.target_id}</Mono>}>
        {open ? <TargetDetails t={open} /> : <Loading />}
      </Drawer>
      <Drawer open={registering} onClose={() => setRegistering(false)} title="Register a lab target" subtitle="Administrators only · validated and audited by the backend" width="max-w-2xl">
        <RegisterTarget onCreated={(t) => {
          setRegistering(false);
          toast({ tone: "success", title: "Target registered", description: `${t.name} (${t.target_id}) was validated and recorded in the audit log.` });
          reload();
          setQuery("target", t.target_id);
        }} />
      </Drawer>
    </Page>
  );
}
