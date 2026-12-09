import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { BrowserRouter } from "react-router";
import { describe, expect, it, vi } from "vitest";
import App from "./App";

describe("dashboard authentication", () => {
  it("shows local sign-in when there is no browser session", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).endsWith("/auth/session")) {
        return { ok: false, status: 401, json: async () => ({ error: { code: "unauthenticated", message: "authentication required" } }) } as Response;
      }
      return { ok: true, status: 200, json: async () => ({ configured: false }) } as Response;
    });
    vi.stubGlobal("fetch", fetchMock);
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    render(
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </QueryClientProvider>,
    );

    expect(await screen.findByRole("heading", { name: /sign in to rivergate/i })).toBeInTheDocument();
    expect(screen.getByLabelText("Username")).toBeInTheDocument();
    expect(await screen.findByText(/oidc sign-in is not configured/i)).toBeInTheDocument();
    vi.unstubAllGlobals();
  });

  it("makes OIDC the normal sign-in and keeps local recovery secondary", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).endsWith("/auth/session")) {
        return { ok: false, status: 401, json: async () => ({ error: { code: "unauthenticated", message: "authentication required" } }) } as Response;
      }
      return { ok: true, status: 200, json: async () => ({ configured: true }) } as Response;
    });
    vi.stubGlobal("fetch", fetchMock);
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    render(
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </QueryClientProvider>,
    );

    expect(await screen.findByRole("link", { name: /continue with keycloak/i })).toHaveAttribute("href", expect.stringContaining("/auth/oidc/login"));
    expect(screen.getByText(/local recovery sign-in/i)).toBeInTheDocument();
    vi.unstubAllGlobals();
  });
});

describe("OSIRIS observability", () => {
  it("loads telemetry for the selected organization", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const path = String(input);
      if (path.endsWith("/auth/session")) {
        return { ok: true, status: 200, json: async () => ({ principal_id: "admin", name: "Rivergate Admin", email: "admin@example.invalid", expires_at: "2030-01-01T00:00:00Z", auth_method: "oidc", password_change_required: false, system_admin: true }) } as Response;
      }
      if (path.endsWith("/api/v1/organizations")) return { ok: true, status: 200, json: async () => ({ items: [{ id: "acme", slug: "acme", display_name: "Acme", created_at: "2026-12-04T12:00:00Z" }] }) } as Response;
      if (path.endsWith("/health/ready")) return { ok: true, status: 200, json: async () => ({ status: "ready" }) } as Response;
      if (path.endsWith("/api/v1/organizations/acme/osiris/overview")) {
        return { ok: true, status: 200, json: async () => ({ sampled_at: "2026-12-04T12:00:00Z", api: { anubis: { requests_24_hours: 12, average_ms: 25, p95_ms: 40 } }, usage_trend: [], anubis: { secrets: { operations_24_hours: 8, failures_24_hours: 0 }, encryption: { operations_24_hours: 2, failures_24_hours: 0 }, dynamic_secrets: { operations_24_hours: 1, failures_24_hours: 0 } }, horus: {}, authorities: [], expired_certificates: 0, expiry_timeline: [], events: [], components: [{ name: "api", status: "ready" }, { name: "worker", status: "ready" }, { name: "postgres", status: "ready" }, { name: "redis", status: "ready" }], alerts: [] }) } as Response;
      }
      return { ok: false, status: 404, json: async () => ({ error: { code: "not_found", message: "not found" } }) } as Response;
    });
    vi.stubGlobal("fetch", fetchMock);
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(<QueryClientProvider client={queryClient}><BrowserRouter><App /></BrowserRouter></QueryClientProvider>);

    fireEvent.click(await screen.findByRole("button", { name: /osiris.*observability/i }));
    expect(await screen.findByRole("heading", { name: "Acme health and activity" })).toBeInTheDocument();
    expect(await screen.findByText("12", { exact: true })).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/organizations/acme/osiris/overview", expect.any(Object));
    vi.unstubAllGlobals();
  });
});
