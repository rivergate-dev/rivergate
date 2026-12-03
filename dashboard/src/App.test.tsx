import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { BrowserRouter } from "react-router";
import { describe, expect, it, vi } from "vitest";
import App from "./App";

describe("dashboard foundation", () => {
  it("renders the Rivergate foundation state without product data", () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("offline")));
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    render(
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </QueryClientProvider>,
    );

    expect(screen.getByRole("heading", { name: /secure infrastructure starts/i })).toBeInTheDocument();
    expect(screen.getByText(/not enabled yet/i)).toBeInTheDocument();
    vi.unstubAllGlobals();
  });
});
