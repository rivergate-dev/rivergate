export type Session = {
  principal_id: string;
  email: string;
  name: string;
  expires_at: string;
  auth_method: "local" | "oidc";
  password_change_required: boolean;
  system_admin: boolean;
};

export type Organization = { id: string; slug: string; display_name: string; created_at: string };
export type Project = { id: string; organization_id: string; slug: string; display_name: string; description: string; created_at: string };
export type Environment = { id: string; organization_id: string; project_id: string; slug: string; display_name: string; created_at: string };
export type Secret = {
  id: string;
  organization_id: string;
  project_id: string;
  environment_id: string;
  name: string;
  description: string;
  type: string;
  tags: string[];
  expires_at?: string;
  version: number;
  created_at: string;
  updated_at: string;
};
export type Version = { id: string; number: number; created_by: string; created_at: string };
export type Member = { principal_id: string; role: string; status: string; email: string; display_name: string };
export type Policy = { id: string; principal_id: string; scope_type: string; scope_id: string; role: string; status: string; created_at: string };
export type Identity = { principal_id: string; issuer: string; subject: string; email: string; name: string; status: string; system_admin: boolean };
export type KeyMetadata = {
  id: string;
  organization_id: string;
  project_id?: string;
  type: string;
  version: number;
  status: string;
  parent_key_id: string;
  parent_key_version: number;
  created_at: string;
  updated_at: string;
};
export type AuditEntry = {
  id: string;
  sequence: number;
  actor_type: string;
  actor_id: string;
  action: string;
  resource_type: string;
  resource_id: string;
  outcome: string;
  request_id: string;
  occurred_at: string;
  event_hash: string;
};
export type KeyRotationJob = {
  id: string;
  organization_id: string;
  project_id: string;
  from_key_id: string;
  from_key_version: number;
  to_key_id: string;
  to_key_version: number;
  status: "running" | "completed";
  processed: number;
  total: number;
  created_at: string;
  updated_at: string;
  completed_at?: string;
};

export type CertificatePolicy = {
  max_validity_days: number;
  allowed_dns: string[];
  allowed_ip_cidrs?: string[];
  allowed_email_domains?: string[];
  allow_ip?: boolean;
  allow_email?: boolean;
  allowed_eku: string[];
  required_eku?: string[];
};
export type CertificateAuthority = {
  id: string;
  organization_id: string;
  project_id: string;
  parent_ca_id?: string;
  name: string;
  type: string;
  key_algorithm?: string;
  certificate_pem: string;
  certificate_chain_pem?: string;
  path_length?: number;
  policy: CertificatePolicy;
  status: string;
  created_at: string;
};
export type Certificate = {
  id: string;
  organization_id: string;
  project_id: string;
  ca_id: string;
  serial_number: string;
  certificate_pem: string;
  certificate_chain_pem?: string;
  subject: Record<string, unknown>;
  dns_names: string[];
  ip_addresses: string[];
  email_addresses: string[];
  purpose: string;
  owner_principal_id: string;
  status: string;
  not_before: string;
  not_after: string;
  revoked_at?: string;
  revocation_reason?: number;
  supersedes_certificate_id?: string;
  provenance: string;
  acme_account_id?: string;
  created_at: string;
};
export type ACMEAccount = {
  id: string;
  directory_url: string;
  account_url: string;
  contact: string[];
  status: string;
  created_at: string;
};
export type DNSProvider = {
  id: string;
  name: string;
  type: string;
  zone_name: string;
  status: string;
  created_at: string;
};

export class APIError extends Error {
  constructor(message: string, readonly status: number, readonly code = "request_failed") {
    super(message);
    this.name = "APIError";
  }
}

export const API_ORIGIN = (import.meta.env.VITE_API_ORIGIN || window.location.origin).replace(/\/+$/, "");

export function formValues(form: HTMLFormElement): Record<string, string> {
  const values: Record<string, string> = {};
  for (const [key, value] of new FormData(form).entries()) {
    if (typeof value === "string") values[key] = value;
  }
  return values;
}

function csrfToken(): string {
  const cookie = document.cookie.split("; ").find((part) => part.startsWith("rivergate_csrf="));
  return cookie ? decodeURIComponent(cookie.slice("rivergate_csrf=".length)) : "";
}

export async function request<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const headers = new Headers({ Accept: "application/json" });
  const options: RequestInit = { method, headers, credentials: "same-origin", cache: "no-store" };
  if (method !== "GET" && method !== "HEAD") {
    const csrf = csrfToken();
    if (csrf) headers.set("X-CSRF-Token", csrf);
  }
  if (body !== undefined) {
    headers.set("Content-Type", "application/json");
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  if (response.status === 204) return undefined as T;
  const result: unknown = await response.json().catch(() => ({}));
  if (!response.ok) {
    const errorBody = result as { error?: { message?: string; code?: string } };
    throw new APIError(errorBody.error?.message ?? `Request failed (${response.status})`, response.status, errorBody.error?.code);
  }
  return result as T;
}

export async function getSession(): Promise<Session | null> {
  try {
    return await request<Session>("/auth/session");
  } catch (error) {
    if (error instanceof APIError && error.status === 401) return null;
    throw error;
  }
}

export function orgPath(organization: string): string {
  return `/api/v1/organizations/${encodeURIComponent(organization)}`;
}

export function projectPath(organization: string, project: string): string {
  return `${orgPath(organization)}/projects/${encodeURIComponent(project)}`;
}

export function environmentPath(organization: string, project: string, environment: string): string {
  return `${projectPath(organization, project)}/environments/${encodeURIComponent(environment)}`;
}

export function secretPath(organization: string, project: string, environment: string, secret: string): string {
  return `${environmentPath(organization, project, environment)}/secrets/${encodeURIComponent(secret)}`;
}
