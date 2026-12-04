import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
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
