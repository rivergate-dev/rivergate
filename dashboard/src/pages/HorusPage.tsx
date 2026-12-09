import { useState, type FormEvent, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { BadgeCheck, Building2, Clipboard, Download, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { Alert, Button, Card, CardHeader, EmptyState, PageHeader, Stat, StatusPill } from "../components/ui";
import { APIError, projectPath, request, type Certificate, type CertificateAuthority, type Organization, type Project, type ACMEAccount, type DNSProvider } from "../lib/api";

type Tab = "authorities" | "certificates" | "acme";
type Purpose = "server_auth" | "client_auth" | "code_signing" | "email_protection";
const purposes: Purpose[] = ["server_auth", "client_auth", "code_signing", "email_protection"];
const reasons = [
  [0, "Unspecified"], [1, "Key compromise"], [2, "CA compromise"], [3, "Affiliation changed"],
  [4, "Superseded"], [5, "Cessation of operation"], [6, "Certificate hold"], [8, "Remove from CRL"],
  [9, "Privilege withdrawn"], [10, "AA compromise"],
] as const;

function ErrorMessage({ error }: { error: unknown }) {
  if (!error) return null;
  return <Alert tone="bad" title={error instanceof APIError ? error.message : "HORUS could not complete the request."} />;
}

function splitList(value: FormDataEntryValue | null): string[] {
  return String(value ?? "").split(/[\n,]/).map((item) => item.trim()).filter(Boolean);
}

function toneForStatus(status: string): "ok" | "warn" | "bad" | "neutral" {
  if (status === "active" || status === "valid") return "ok";
  if (status === "disabled" || status === "superseded" || status === "expired") return "warn";
  if (status === "revoked" || status === "destroyed" || status === "invalid") return "bad";
  return "neutral";
}

function date(value?: string): string {
  if (!value) return "—";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? "—" : parsed.toLocaleString();
}

function copyText(value: string) {
  if (navigator.clipboard) void navigator.clipboard.writeText(value);
}

function downloadText(filename: string, value: string) {
  const url = URL.createObjectURL(new Blob([value], { type: "application/x-pem-file" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function FormFrame({ title, description, onSubmit, children, submitLabel = "Save", wide = false }: {
  title: string;
  description?: string;
  onSubmit: (event: FormEvent<HTMLFormElement>) => Promise<void>;
  children: ReactNode;
  submitLabel?: string;
  wide?: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(true);
    setError(null);
    try {
      await onSubmit(event);
      form.reset();
    } catch (cause) {
      setError(cause);
    } finally {
      setBusy(false);
    }
  }
  return <Card>
    <CardHeader title={title} description={description} />
    <form className={`grid gap-4 ${wide ? "" : "max-w-3xl"}`} onSubmit={(event) => void submit(event)}>
      {children}
      <ErrorMessage error={error} />
      <div><Button disabled={busy} type="submit" variant="primary">{busy ? "Working…" : submitLabel}</Button></div>
    </form>
  </Card>;
}

function Field({ label, name, required = false, defaultValue, placeholder, inputMode, type = "text", min, max, pattern, help }: {
  label: string; name: string; required?: boolean; defaultValue?: string | number; placeholder?: string;
  inputMode?: "text" | "email" | "numeric"; type?: string; min?: number; max?: number; pattern?: string; help?: string;
}) {
  return <label className="grid gap-1.5 text-xs text-muted">{label}
    <input autoComplete="off" className="rounded-lg border border-line-strong bg-bg px-3 py-2.5 text-sm text-text placeholder:text-dim" defaultValue={defaultValue} inputMode={inputMode} max={max} min={min} name={name} pattern={pattern} placeholder={placeholder} required={required} type={type} />
    {help && <span className="text-[11px] leading-4 text-dim">{help}</span>}
  </label>;
}

function TextArea({ label, name, required = false, rows = 5, placeholder, help }: { label: string; name: string; required?: boolean; rows?: number; placeholder?: string; help?: string }) {
  return <label className="grid gap-1.5 text-xs text-muted">{label}
    <textarea autoComplete="off" className="min-h-28 rounded-lg border border-line-strong bg-bg px-3 py-2.5 font-mono text-xs leading-5 text-text placeholder:text-dim" name={name} placeholder={placeholder} required={required} rows={rows} />
    {help && <span className="text-[11px] leading-4 text-dim">{help}</span>}
  </label>;
}

function PEMResult({ certificate }: { certificate: Certificate }) {
  const pem = certificate.certificate_chain_pem || certificate.certificate_pem;
  return <Card className="border-accent-strong/30">
    <CardHeader title="Certificate issued" description={`Serial ${certificate.serial_number} · expires ${date(certificate.not_after)}`} action={<StatusPill tone="ok">Issued</StatusPill>} />
    <div className="flex flex-wrap gap-2">
      <Button onClick={() => copyText(pem)}><Clipboard className="size-3.5" />Copy chain</Button>
      <Button onClick={() => downloadText(`${certificate.id}.chain.pem`, pem)}><Download className="size-3.5" />Download chain</Button>
    </div>
    <details className="mt-4"><summary className="cursor-pointer text-xs text-accent-text">Show public certificate chain</summary><pre className="mt-3 max-h-72 overflow-auto rounded-lg bg-bg p-3 font-mono text-[10px] leading-4 text-muted">{pem}</pre></details>
    <p className="mt-3 break-all font-mono text-[10px] text-dim">Certificate ID: {certificate.id}</p>
  </Card>;
}

export function HorusPage({ organization }: { organization: Organization | null }) {
  const [projectID, setProjectID] = useState("");
  const [tab, setTab] = useState<Tab>("authorities");
  const [issued, setIssued] = useState<Certificate | null>(null);
  const client = useQueryClient();
  const projects = useQuery({
    queryKey: ["horus-projects", organization?.id],
    queryFn: () => request<{ items: Project[] }>(`${orgPathForProjects(organization!.id)}`),
    enabled: !!organization,
  });
  const project = projects.data?.items.find((item) => item.id === projectID) ?? projects.data?.items[0] ?? null;

  async function createProject(event: FormEvent<HTMLFormElement>) {
    const data = new FormData(event.currentTarget);
    const created = await request<Project>(orgPathForProjects(organization!.id), "POST", {
      slug: String(data.get("slug")), display_name: String(data.get("display_name")), description: String(data.get("description") ?? ""),
    });
    setProjectID(created.id);
    await client.invalidateQueries({ queryKey: ["horus-projects", organization!.id] });
  }

  if (!organization) return <EmptyState title="Choose an organization" detail="Select an organization to manage its certificate authorities and certificates." />;

  return <section className="grid gap-6">
    <PageHeader eyebrow="HORUS · PKI & Certificate Management" title="Certificate lifecycle" description="Manage CA policy, issue and renew X.509 certificates, revoke credentials, and configure ACME DNS-01. CA signing keys stay inside ANUBIS." actions={<StatusPill tone="neutral"><ShieldCheck className="size-3.5" />ANUBIS protected signing</StatusPill>} />
    <Card className="grid gap-4 md:grid-cols-[minmax(0,1fr)_auto] md:items-end">
      <label className="grid max-w-xl gap-1.5 text-xs text-muted">Project
        <select className="rounded-lg border border-line-strong bg-bg px-3 py-2.5 text-sm text-text" onChange={(event) => { setProjectID(event.target.value); setIssued(null); }} value={project?.id ?? ""}>
          <option value="">Select project</option>{projects.data?.items.map((item) => <option key={item.id} value={item.id}>{item.display_name} · {item.slug}</option>)}
        </select>
      </label>
      <p className="text-xs text-dim">{project ? `${organization.display_name} / ${project.display_name}` : "Choose a project to continue."}</p>
      {projects.error && <div className="md:col-span-2"><ErrorMessage error={projects.error} /></div>}
    </Card>
    {projects.isPending && <p className="text-sm text-dim">Loading projects…</p>}
    {projects.isError && <EmptyState title="Projects are unavailable" detail="Check your organization membership and try again." />}
    {projects.isSuccess && !project && <FormFrame title="Create a project for HORUS" description="Certificate authorities and certificate inventory are scoped to a project." submitLabel="Create project" onSubmit={createProject}>
      <div className="grid gap-3 sm:grid-cols-2"><Field label="Project slug" name="slug" required pattern="[a-z][a-z0-9-]{0,62}" placeholder="payments" help="Start with a lowercase letter; use lowercase letters, numbers and hyphens." /><Field label="Display name" name="display_name" required placeholder="Payments" /></div>
      <Field label="Description" name="description" placeholder="PKI for payment services" />
    </FormFrame>}
    {project && <HorusWorkspace key={project.id} organization={organization} project={project} tab={tab} setTab={setTab} issued={issued} setIssued={setIssued} />}
  </section>;
}

function orgPathForProjects(organizationID: string) {
  return `/api/v1/organizations/${encodeURIComponent(organizationID)}/projects`;
}

function HorusWorkspace({ organization, project, tab, setTab, issued, setIssued }: {
  organization: Organization; project: Project; tab: Tab; setTab: (tab: Tab) => void; issued: Certificate | null; setIssued: (cert: Certificate | null) => void;
}) {
  const client = useQueryClient();
  const base = projectPath(organization.id, project.id);
  const caQuery = useQuery({ queryKey: ["horus-cas", organization.id, project.id], queryFn: () => request<CertificateAuthority[]>(`${base}/certificate-authorities`) });
  const certificateQuery = useQuery({ queryKey: ["horus-certificates", organization.id, project.id], queryFn: () => request<Certificate[]>(`${base}/certificates`) });
  const accountsQuery = useQuery({ queryKey: ["horus-acme-accounts", organization.id, project.id], queryFn: () => request<ACMEAccount[]>(`${base}/acme/accounts`) });
  const providersQuery = useQuery({ queryKey: ["horus-dns-providers", organization.id, project.id], queryFn: () => request<DNSProvider[]>(`${base}/dns-providers`) });

  async function refresh() {
    await Promise.all([
      client.invalidateQueries({ queryKey: ["horus-cas", organization.id, project.id] }),
      client.invalidateQueries({ queryKey: ["horus-certificates", organization.id, project.id] }),
      client.invalidateQueries({ queryKey: ["horus-acme-accounts", organization.id, project.id] }),
      client.invalidateQueries({ queryKey: ["horus-dns-providers", organization.id, project.id] }),
    ]);
  }

  const authorities = caQuery.data ?? [];
  const certificates = certificateQuery.data ?? [];
  const accounts = accountsQuery.data ?? [];
  const providers = providersQuery.data ?? [];
  const activeCAs = authorities.filter((ca) => ca.status === "active").length;
  const activeCertificates = certificates.filter((certificate) => certificate.status === "active").length;

  return <>
    <div className="grid gap-3 sm:grid-cols-3">
      <Stat icon={Building2} label="Certificate authorities" value={caQuery.isSuccess ? authorities.length : "—"} detail={caQuery.isSuccess ? `${activeCAs} active` : caQuery.isPending ? "Loading status…" : "Unavailable"} />
      <Stat icon={BadgeCheck} label="Certificates" value={certificateQuery.isSuccess ? certificates.length : "—"} detail={certificateQuery.isSuccess ? `${activeCertificates} active` : certificateQuery.isPending ? "Loading status…" : "Unavailable"} />
      <Stat icon={RefreshCw} label="ACME integrations" value={accountsQuery.isSuccess && providersQuery.isSuccess ? accounts.length + providers.length : "—"} detail={accountsQuery.isSuccess && providersQuery.isSuccess ? `${accounts.length} accounts · ${providers.length} DNS providers` : "Loading or unavailable"} />
    </div>
    <div className="flex flex-wrap gap-2 border-b border-line" role="tablist" aria-label="HORUS sections">
      {([ ["authorities", "Authorities"], ["certificates", "Certificates"], ["acme", "ACME & DNS-01"] ] as const).map(([id, label]) => <button aria-selected={tab === id} className={`border-b-2 px-3 py-2 text-xs font-semibold ${tab === id ? "border-accent-strong text-text" : "border-transparent text-muted hover:text-text"}`} key={id} onClick={() => { setTab(id); setIssued(null); }} role="tab" type="button">{label}</button>)}
    </div>
    {issued && <PEMResult certificate={issued} />}
    {tab === "authorities" && <AuthoritiesPanel base={base} authorities={authorities} certificates={certificates} loading={caQuery.isPending} failed={caQuery.isError} onRefresh={refresh} />}
    {tab === "certificates" && <CertificatesPanel base={base} authorities={authorities} certificates={certificates} loading={certificateQuery.isPending} failed={certificateQuery.isError} providers={providers} onRefresh={refresh} setIssued={setIssued} />}
    {tab === "acme" && <ACMEPanel base={base} accounts={accounts} providers={providers} accountsLoading={accountsQuery.isPending} providersLoading={providersQuery.isPending} accountsFailed={accountsQuery.isError} providersFailed={providersQuery.isError} onRefresh={refresh} setIssued={setIssued} />}
    {(caQuery.error || certificateQuery.error || (tab === "acme" && (accountsQuery.error || providersQuery.error))) && <ErrorMessage error={caQuery.error ?? certificateQuery.error ?? accountsQuery.error ?? providersQuery.error} />}
  </>;
}

function AuthoritiesPanel({ base, authorities, certificates, loading, failed, onRefresh }: { base: string; authorities: CertificateAuthority[]; certificates: Certificate[]; loading: boolean; failed: boolean; onRefresh: () => Promise<void> }) {
  const [selectedCAID, setSelectedCAID] = useState("");
  const [error, setError] = useState<unknown>(null);
  const selected = authorities.find((ca) => ca.id === selectedCAID) ?? null;
  const parents = authorities.filter((ca) => ca.type !== "external" && ca.status === "active");

  async function createCA(event: FormEvent<HTMLFormElement>) {
    const form = event.currentTarget;
    const data = new FormData(form);
    const kind = String(data.get("ca_type"));
    const parentID = String(data.get("parent_ca_id") ?? "");
    const allowedDNS = splitList(data.get("allowed_dns"));
    const allowedEKU = data.getAll("allowed_eku").map(String);
    const allowedIPCIDRs = splitList(data.get("allowed_ip_cidrs"));
    const allowedEmailDomains = splitList(data.get("allowed_email_domains"));
    const body = {
      name: String(data.get("name")), common_name: String(data.get("common_name")),
      key_algorithm: String(data.get("key_algorithm")),
      validity_days: Number(data.get("validity_days")),
      path_length: data.get("path_length") === "" ? null : Number(data.get("path_length")),
      policy: {
        max_validity_days: Number(data.get("max_validity_days")),
        allowed_dns: allowedDNS,
        allowed_ip_cidrs: allowedIPCIDRs,
        allowed_email_domains: allowedEmailDomains,
        allow_ip: allowedIPCIDRs.length > 0,
        allow_email: allowedEmailDomains.length > 0,
        allowed_eku: allowedEKU,
        required_eku: [],
      },
    };
    const path = kind === "intermediate" ? `${base}/certificate-authorities/${encodeURIComponent(parentID)}/intermediates` : `${base}/certificate-authorities`;
    const created = await request<CertificateAuthority>(path, "POST", body);
    setSelectedCAID(created.id);
    setError(null);
    await onRefresh();
    form.reset();
  }

  async function importExternal(event: FormEvent<HTMLFormElement>) {
    const data = new FormData(event.currentTarget);
    await request(`${base}/certificate-authorities/external`, "POST", { name: String(data.get("name")), certificate_pem: String(data.get("certificate_pem")) });
    await onRefresh();
  }

  async function setStatus(ca: CertificateAuthority) {
    setError(null);
    try {
      await request(`${base}/certificate-authorities/${encodeURIComponent(ca.id)}/status`, "PUT", { status: ca.status === "active" ? "disabled" : "active" });
      await onRefresh();
    } catch (cause) { setError(cause); }
  }

  async function destroy(ca: CertificateAuthority) {
    if (!window.confirm(`Destroy the protected signing key for “${ca.name}”? This cannot be undone.`)) return;
    setError(null);
    try {
      await request(`${base}/certificate-authorities/${encodeURIComponent(ca.id)}/destroy`, "POST");
      await onRefresh();
    } catch (cause) { setError(cause); }
  }

  const liveCertificateCount = selected ? certificates.filter((certificate) => certificate.ca_id === selected.id && new Date(certificate.not_after) > new Date()).length : 0;
  return <div className="grid gap-5 xl:grid-cols-[minmax(0,1.15fr)_minmax(300px,0.85fr)]">
    <div className="grid content-start gap-5">
      <Card>
        <CardHeader title="CA hierarchy" description="Root and intermediate CA keys remain protected by ANUBIS. External CA imports contain public certificates only." action={<span className="inline-flex items-center gap-1 text-[11px] text-accent-text"><ShieldCheck className="size-3.5" />No key export</span>} />
        {loading ? <p className="text-sm text-dim">Loading certificate authorities…</p> : authorities.length === 0 && !failed ? <EmptyState title="No certificate authorities" detail="Create a root CA or import an external CA certificate to start a trust hierarchy." /> : authorities.length > 0 && <div className="overflow-x-auto"><table className="w-full min-w-[720px] text-left text-xs"><thead className="text-[10px] uppercase tracking-wide text-dim"><tr><th className="pb-2">Authority</th><th className="pb-2">Type</th><th className="pb-2">Signing algorithm</th><th className="pb-2">Status</th><th className="pb-2">Parent</th></tr></thead><tbody className="divide-y divide-line">{authorities.map((ca) => <tr className="cursor-pointer hover:bg-surface-2/60" key={ca.id} onClick={() => setSelectedCAID(ca.id)}><td className="py-3 pr-3"><p className="font-medium text-text">{ca.name}</p><p className="mt-1 font-mono text-[10px] text-dim">{ca.id}</p></td><td className="py-3 pr-3 capitalize text-muted">{ca.type}</td><td className="py-3 pr-3 font-mono text-[10px] text-muted">{ca.key_algorithm || "external"}</td><td className="py-3 pr-3"><StatusPill tone={toneForStatus(ca.status)}>{ca.status}</StatusPill></td><td className="py-3 font-mono text-[10px] text-dim">{ca.parent_ca_id || "—"}</td></tr>)}</tbody></table></div>}
        <ErrorMessage error={error} />
      </Card>
      {selected && <Card>
        <CardHeader title={selected.name} description={`${selected.type} · ${selected.key_algorithm || "external"} · ${selected.id}`} action={<StatusPill tone={toneForStatus(selected.status)}>{selected.status}</StatusPill>} />
        <div className="flex flex-wrap gap-2">
          {selected.type !== "external" && selected.status !== "destroyed" && <Button onClick={() => void setStatus(selected)}>{selected.status === "active" ? "Disable issuance" : "Enable issuance"}</Button>}
          {selected.type !== "external" && selected.status !== "destroyed" && <Button onClick={() => void destroy(selected)} variant="secondary">Destroy key</Button>}
        </div>
        {selected.type === "external" && <p className="mt-3 text-xs leading-5 text-muted">This authority contains public trust material only. HORUS does not control its issuer signing key.</p>}
        {selected.type !== "external" && <p className="mt-3 text-xs leading-5 text-dim">{liveCertificateCount} unexpired certificate records are associated with this CA. Destruction is blocked while certificates or children remain live.</p>}
        <details className="mt-4"><summary className="cursor-pointer text-xs text-accent-text">Public CA chain</summary><pre className="mt-3 max-h-64 overflow-auto rounded-lg bg-bg p-3 font-mono text-[10px] leading-4 text-muted">{selected.certificate_chain_pem || selected.certificate_pem}</pre><div className="mt-2 flex gap-2"><Button onClick={() => copyText(selected.certificate_chain_pem || selected.certificate_pem)}><Clipboard className="size-3.5" />Copy</Button><Button onClick={() => downloadText(`${selected.id}.ca-chain.pem`, selected.certificate_chain_pem || selected.certificate_pem)}><Download className="size-3.5" />Download</Button></div></details>
      </Card>}
      <FormFrame title="Create a CA" description="Root keys are created in ANUBIS. An intermediate inherits a narrower policy from its active parent." submitLabel="Create CA" onSubmit={createCA}>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="grid gap-1.5 text-xs text-muted">CA type<select className="rounded-lg border border-line-strong bg-bg px-3 py-2.5 text-sm text-text" name="ca_type"><option value="root">Root</option><option value="intermediate">Intermediate</option></select></label>
          <label className="grid gap-1.5 text-xs text-muted">Parent CA for intermediate<select className="rounded-lg border border-line-strong bg-bg px-3 py-2.5 text-sm text-text" defaultValue="" name="parent_ca_id"><option value="">Select active parent</option>{parents.map((ca) => <option key={ca.id} value={ca.id}>{ca.name} · {ca.type}</option>)}</select></label>
          <Field label="Name" name="name" required placeholder="payments-root" />
          <Field label="Common name" name="common_name" required placeholder="Payments Root CA" />
          <label className="grid gap-1.5 text-xs text-muted">CA signing algorithm<select className="rounded-lg border border-line-strong bg-bg px-3 py-2.5 text-sm text-text" defaultValue="ECDSA_P256" name="key_algorithm"><option value="ECDSA_P256">ECDSA P-256 · broad compatibility</option><option value="ML_DSA_44">ML-DSA-44 · post-quantum</option><option value="ML_DSA_65">ML-DSA-65 · post-quantum</option><option value="ML_DSA_87">ML-DSA-87 · post-quantum</option></select></label>
          <Field label="CA validity in days" name="validity_days" type="number" min={1} max={3650} defaultValue={3650} required />
          <Field label="Maximum leaf validity in days" name="max_validity_days" type="number" min={1} max={397} defaultValue={90} required />
          <Field label="Path length (blank means unconstrained)" name="path_length" type="number" min={0} max={8} />
          <Field label="Allowed DNS suffixes" name="allowed_dns" placeholder="example.com, svc.example.com" help="Comma or newline separated. Leaf SANs must be within these suffixes." />
          <Field label="Allowed IP CIDRs" name="allowed_ip_cidrs" placeholder="10.0.0.0/8" />
          <Field label="Allowed email domains" name="allowed_email_domains" placeholder="example.com" />
        </div>
        <fieldset className="grid gap-2"><legend className="text-xs text-muted">Allowed extended key usages</legend><div className="flex flex-wrap gap-x-5 gap-y-2">{purposes.map((purpose) => <label className="flex items-center gap-2 text-xs text-text" key={purpose}><input className="accent-accent-strong" defaultChecked={purpose === "server_auth"} name="allowed_eku" type="checkbox" value={purpose} />{purpose.replaceAll("_", " ")}</label>)}</div></fieldset>
      </FormFrame>
    </div>
    <FormFrame title="Import external CA certificate" description="Adds an existing CA's public certificate to HORUS inventory. It does not import a private key or enable external signing." submitLabel="Import public certificate" onSubmit={importExternal}>
      <Field label="Name" name="name" required placeholder="corporate-ca" />
      <TextArea label="CA certificate PEM" name="certificate_pem" required rows={9} placeholder="-----BEGIN CERTIFICATE-----" help="Public certificate only. Private key material must never be pasted here." />
    </FormFrame>
  </div>;
}

function CertificatesPanel({ base, authorities, certificates, loading, failed, providers, onRefresh, setIssued }: {
  base: string; authorities: CertificateAuthority[]; certificates: Certificate[]; loading: boolean; failed: boolean; providers: DNSProvider[]; onRefresh: () => Promise<void>; setIssued: (certificate: Certificate | null) => void;
}) {
  const [selectedCA, setSelectedCA] = useState("");
  const [selectedCertID, setSelectedCertID] = useState("");
  const [error, setError] = useState<unknown>(null);
  const selected = certificates.find((cert) => cert.id === selectedCertID) ?? null;
  const issuers = authorities.filter((ca) => ca.status === "active" && ca.type !== "external");

  async function issue(event: FormEvent<HTMLFormElement>) {
    const data = new FormData(event.currentTarget);
    const created = await request<Certificate>(`${base}/certificate-authorities/${encodeURIComponent(selectedCA)}/certificates`, "POST", { csr_pem: String(data.get("csr_pem")), purpose: String(data.get("purpose")) });
    setIssued(created);
    await onRefresh();
  }

  async function renew(event: FormEvent<HTMLFormElement>) {
    if (!selected) return;
    const data = new FormData(event.currentTarget);
    const input = { csr_pem: String(data.get("csr_pem")), purpose: selected.purpose };
    let replacement: Certificate;
    if (selected.provenance === "acme" && selected.acme_account_id) {
      const providerID = String(data.get("dns_provider_id"));
      replacement = await request<Certificate>(`${base}/acme/accounts/${encodeURIComponent(selected.acme_account_id)}/dns-providers/${encodeURIComponent(providerID)}/certificates/${encodeURIComponent(selected.id)}/renew`, "POST", input);
    } else {
      replacement = await request<Certificate>(`${base}/certificates/${encodeURIComponent(selected.id)}/renew`, "POST", input);
    }
    setIssued(replacement);
    setSelectedCertID(replacement.id);
    await onRefresh();
  }

  async function revoke() {
    if (!selected) return;
    const reasonCode = Number(document.querySelector<HTMLSelectElement>("#horus-revoke-reason")?.value ?? 0);
    if (!window.confirm(`Revoke certificate ${selected.serial_number}? The operation is recorded in the CA revocation list.`)) return;
    setError(null);
    try {
      await request(`${base}/certificates/${encodeURIComponent(selected.id)}/revoke`, "POST", { reason_code: reasonCode });
      await onRefresh();
    } catch (cause) { setError(cause); }
  }

  return <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(320px,0.8fr)]">
    <div className="grid content-start gap-5">
      <Card>
        <CardHeader title="Certificate inventory" description="Public certificates and lifecycle state. Leaf private keys remain with their requesting clients." />
        {loading ? <p className="text-sm text-dim">Loading certificates…</p> : certificates.length === 0 && !failed ? <EmptyState title="No certificates issued" detail="Issue a certificate from a signed CSR or configure an ACME DNS-01 account." /> : certificates.length > 0 && <div className="overflow-x-auto"><table className="w-full min-w-[700px] text-left text-xs"><thead className="text-[10px] uppercase tracking-wide text-dim"><tr><th className="pb-2">Subject and SANs</th><th className="pb-2">Source</th><th className="pb-2">Status</th><th className="pb-2">Expires</th></tr></thead><tbody className="divide-y divide-line">{certificates.map((cert) => <tr className="cursor-pointer hover:bg-surface-2/60" key={cert.id} onClick={() => setSelectedCertID(cert.id)}><td className="py-3 pr-3"><p className="font-medium text-text">{String(cert.subject?.common_name ?? cert.dns_names?.[0] ?? cert.serial_number)}</p><p className="mt-1 max-w-sm truncate text-[10px] text-dim">{cert.dns_names?.join(", ") || cert.ip_addresses?.join(", ") || "No DNS SAN"}</p></td><td className="py-3 pr-3 capitalize text-muted">{cert.provenance || "internal"}</td><td className="py-3 pr-3"><StatusPill tone={toneForStatus(cert.status)}>{cert.status}</StatusPill></td><td className="py-3 text-muted">{date(cert.not_after)}</td></tr>)}</tbody></table></div>}
        <ErrorMessage error={error} />
      </Card>
      {selected && <Card>
        <CardHeader title="Certificate details" description={`${selected.serial_number} · ${selected.ca_id}`} action={<StatusPill tone={toneForStatus(selected.status)}>{selected.status}</StatusPill>} />
        <dl className="grid gap-x-4 gap-y-2 text-xs sm:grid-cols-2"><dt className="text-dim">Purpose</dt><dd className="text-text">{selected.purpose}</dd><dt className="text-dim">Issued</dt><dd className="text-text">{date(selected.not_before)}</dd><dt className="text-dim">Expires</dt><dd className="text-text">{date(selected.not_after)}</dd><dt className="text-dim">Provenance</dt><dd className="text-text">{selected.provenance || "internal"}</dd></dl>
        <details className="mt-4"><summary className="cursor-pointer text-xs text-accent-text">Show certificate PEM</summary><pre className="mt-3 max-h-56 overflow-auto rounded-lg bg-bg p-3 font-mono text-[10px] leading-4 text-muted">{selected.certificate_chain_pem || selected.certificate_pem}</pre><div className="mt-2 flex gap-2"><Button onClick={() => copyText(selected.certificate_chain_pem || selected.certificate_pem)}><Clipboard className="size-3.5" />Copy chain</Button><Button onClick={() => downloadText(`${selected.id}.pem`, selected.certificate_chain_pem || selected.certificate_pem)}><Download className="size-3.5" />Download</Button></div></details>
        {selected.status === "active" && <div className="mt-5 grid gap-4 border-t border-line pt-4">
          <FormFrame title="Renew certificate" description="Paste a CSR containing the replacement public key and the SANs permitted by the issuer." submitLabel="Issue replacement" onSubmit={renew}>
            {selected.provenance === "acme" && <label className="grid gap-1.5 text-xs text-muted">DNS provider<select className="rounded-lg border border-line-strong bg-bg px-3 py-2.5 text-sm text-text" name="dns_provider_id" required>{providers.filter((provider) => provider.status === "active").map((provider) => <option key={provider.id} value={provider.id}>{provider.name} · {provider.zone_name}</option>)}</select></label>}
            <TextArea label="Replacement CSR PEM" name="csr_pem" required rows={5} placeholder="-----BEGIN CERTIFICATE REQUEST-----" />
          </FormFrame>
          <div className="flex flex-wrap items-end gap-3 rounded-xl border border-line bg-surface-2 p-4"><label className="grid gap-1 text-xs text-muted">Revocation reason<select className="rounded-lg border border-line-strong bg-bg px-3 py-2 text-sm text-text" id="horus-revoke-reason">{reasons.map(([code, label]) => <option key={code} value={code}>{code} · {label}</option>)}</select></label><Button onClick={() => void revoke()} variant="secondary"><ShieldAlert className="size-3.5 text-bad" />Revoke certificate</Button></div>
        </div>}
      </Card>}
    </div>
    <div className="grid content-start gap-5">
      <FormFrame title="Issue from a private CA" description="HORUS validates the CSR and issuer policy. Keep the matching private key with the requesting workload." submitLabel="Issue certificate" onSubmit={issue}>
        <label className="grid gap-1.5 text-xs text-muted">Issuing CA<select className="rounded-lg border border-line-strong bg-bg px-3 py-2.5 text-sm text-text" onChange={(event) => setSelectedCA(event.target.value)} required value={selectedCA}><option value="">Select active CA</option>{issuers.map((ca) => <option key={ca.id} value={ca.id}>{ca.name} · {ca.type}</option>)}</select></label>
        <label className="grid gap-1.5 text-xs text-muted">Purpose<select className="rounded-lg border border-line-strong bg-bg px-3 py-2.5 text-sm text-text" defaultValue="server_auth" name="purpose">{purposes.map((purpose) => <option key={purpose} value={purpose}>{purpose.replaceAll("_", " ")}</option>)}</select></label>
        <TextArea label="Certificate signing request (PEM)" name="csr_pem" required rows={7} placeholder="-----BEGIN CERTIFICATE REQUEST-----" help="CSR private key is not uploaded. HORUS stores only the signed certificate and public metadata." />
      </FormFrame>
      <Card>
        <CardHeader title="Revocation endpoints" description="Issued certificates advertise public CRL and OCSP URLs when HORUS has a public base URL configured." />
        <p className="text-xs leading-5 text-muted">Revocation changes the certificate status and invalidates the cached CRL. Relying parties must be able to reach the issuer's public endpoint and check status according to their own policy.</p>
      </Card>
    </div>
  </div>;
}

function ACMEPanel({ base, accounts, providers, accountsLoading, providersLoading, accountsFailed, providersFailed, onRefresh, setIssued }: { base: string; accounts: ACMEAccount[]; providers: DNSProvider[]; accountsLoading: boolean; providersLoading: boolean; accountsFailed: boolean; providersFailed: boolean; onRefresh: () => Promise<void>; setIssued: (cert: Certificate | null) => void }) {
  async function createAccount(event: FormEvent<HTMLFormElement>) {
    const data = new FormData(event.currentTarget);
    await request<ACMEAccount>(`${base}/acme/accounts`, "POST", {
      directory_url: String(data.get("directory_url")), contact_email: String(data.get("contact_email")), agree_to_terms: data.get("agree_to_terms") === "on",
    });
    await onRefresh();
  }
  async function configureProvider(event: FormEvent<HTMLFormElement>) {
    const data = new FormData(event.currentTarget);
    await request(`${base}/dns-providers/cloudflare`, "POST", {
      name: String(data.get("name")), environment_id: String(data.get("environment_id")), secret_id: String(data.get("secret_id")),
      zone_id: String(data.get("zone_id")), zone_name: String(data.get("zone_name")),
    });
    await onRefresh();
  }
  async function issueACME(event: FormEvent<HTMLFormElement>) {
    const data = new FormData(event.currentTarget);
    const accountID = String(data.get("account_id"));
    const providerID = String(data.get("provider_id"));
    const cert = await request<Certificate>(`${base}/acme/accounts/${encodeURIComponent(accountID)}/dns-providers/${encodeURIComponent(providerID)}/certificates`, "POST", { csr_pem: String(data.get("csr_pem")), purpose: "server_auth" });
    setIssued(cert);
    await onRefresh();
  }

  return <div className="grid gap-5 xl:grid-cols-2">
    <div className="grid content-start gap-5">
      <Card>
        <CardHeader title="ACME accounts" description="Account signing keys are created and used within ANUBIS." />
        {accountsLoading ? <p className="text-sm text-dim">Loading ACME accounts…</p> : accounts.length === 0 && !accountsFailed ? <EmptyState title="No ACME account" detail="Register an account with Let's Encrypt production or staging before requesting DNS-01 certificates." /> : <ul className="grid gap-2">{accounts.map((account) => <li className="rounded-xl border border-line bg-surface-2 p-3" key={account.id}><div className="flex flex-wrap items-center justify-between gap-2"><p className="font-mono text-xs text-text">{account.id}</p><StatusPill tone={toneForStatus(account.status)}>{account.status}</StatusPill></div><p className="mt-2 break-all text-[11px] text-muted">{account.directory_url}</p><p className="mt-1 text-[11px] text-dim">{account.contact.join(", ")} · registered {date(account.created_at)}</p></li>)}</ul>}
      </Card>
      <FormFrame title="Register ACME account" description="Only Let's Encrypt production and staging directories are accepted. Account key material never leaves ANUBIS." submitLabel="Register account" onSubmit={createAccount}>
        <label className="grid gap-1.5 text-xs text-muted">Directory<select className="rounded-lg border border-line-strong bg-bg px-3 py-2.5 text-sm text-text" name="directory_url"><option value="https://acme-v02.api.letsencrypt.org/directory">Let's Encrypt production</option><option value="https://acme-staging-v02.api.letsencrypt.org/directory">Let's Encrypt staging</option></select></label>
        <Field label="Contact email" name="contact_email" required type="email" placeholder="pki-ops@example.com" />
        <label className="flex items-start gap-2 text-xs leading-5 text-muted"><input className="mt-1 accent-accent-strong" name="agree_to_terms" required type="checkbox" />I agree to the ACME CA terms of service for this account.</label>
      </FormFrame>
      <FormFrame title="Configure Cloudflare DNS-01" description="Store the DNS API token as an ANUBIS api_key secret first. Enter only its tenant-scoped environment and secret IDs here." submitLabel="Save DNS provider" onSubmit={configureProvider}>
        <Field label="Provider name" name="name" required placeholder="example-zone" />
        <div className="grid gap-3 sm:grid-cols-2"><Field label="ANUBIS environment ID" name="environment_id" required /><Field label="ANUBIS secret ID" name="secret_id" required /></div>
        <div className="grid gap-3 sm:grid-cols-2"><Field label="Cloudflare zone ID" name="zone_id" required /><Field label="Zone name" name="zone_name" required placeholder="example.com" /></div>
      </FormFrame>
    </div>
    <div className="grid content-start gap-5">
      <Card>
        <CardHeader title="DNS providers" description="Provider records contain secret references, not API token values." />
        {providersLoading ? <p className="text-sm text-dim">Loading DNS providers…</p> : providers.length === 0 && !providersFailed ? <EmptyState title="No DNS provider" detail="Configure a Cloudflare zone and an ANUBIS secret reference for DNS challenge automation." /> : <ul className="grid gap-2">{providers.map((provider) => <li className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-surface-2 p-3" key={provider.id}><div><p className="text-xs font-medium text-text">{provider.name}</p><p className="mt-1 text-[11px] text-muted">{provider.type} · {provider.zone_name}</p><p className="mt-1 font-mono text-[10px] text-dim">{provider.id}</p></div><StatusPill tone={toneForStatus(provider.status)}>{provider.status}</StatusPill></li>)}</ul>}
      </Card>
      <FormFrame title="Request ACME certificate" description="DNS-01 challenges can take several minutes. Paste a CSR for the key that will be installed at the relying service." submitLabel="Request certificate" onSubmit={issueACME} wide>
        <label className="grid gap-1.5 text-xs text-muted">ACME account<select className="rounded-lg border border-line-strong bg-bg px-3 py-2.5 text-sm text-text" name="account_id" required>{accounts.filter((item) => item.status === "active").map((account) => <option key={account.id} value={account.id}>{account.id} · {account.directory_url.includes("staging") ? "staging" : "production"}</option>)}</select></label>
        <label className="grid gap-1.5 text-xs text-muted">DNS provider<select className="rounded-lg border border-line-strong bg-bg px-3 py-2.5 text-sm text-text" name="provider_id" required>{providers.filter((item) => item.status === "active").map((provider) => <option key={provider.id} value={provider.id}>{provider.name} · {provider.zone_name}</option>)}</select></label>
        <TextArea label="Certificate signing request (PEM)" name="csr_pem" required rows={8} placeholder="-----BEGIN CERTIFICATE REQUEST-----" help="DNS SANs must belong to the selected zone. Wildcard names are supported with DNS-01." />
      </FormFrame>
      <Alert title="Before enabling production issuance" tone="warn">The API needs outbound HTTPS to Let's Encrypt and api.cloudflare.com, and DNS resolution for TXT propagation checks. Use staging first. The dashboard never receives DNS tokens or CA private keys.</Alert>
    </div>
  </div>;
}
