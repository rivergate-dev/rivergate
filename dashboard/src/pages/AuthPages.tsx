import { useState, type FormEvent, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { APIError, API_ORIGIN, request } from "../lib/api";

function AuthFrame({ children, title }: { children: ReactNode; title: string }) {
  return (
    <main className="grid min-h-screen place-items-center bg-[#080d19] px-5 py-10 text-slate-100">
      <section className="w-full max-w-md rounded-3xl border border-white/10 bg-[#0d1423] p-7 shadow-2xl sm:p-9">
        <div className="mb-8 flex items-center gap-3">
          <span className="grid size-10 place-items-center rounded-xl bg-cyan-300 text-sm font-black text-slate-950">RG</span>
          <div>
            <p className="text-sm font-bold tracking-[0.18em] text-white">RIVERGATE</p>
            <p className="text-[11px] text-slate-500">ANUBIS · THOTH</p>
          </div>
        </div>
        <h1 className="text-xl font-semibold text-white">{title}</h1>
        {children}
      </section>
    </main>
  );
}

function FormError({ children }: { children: string }) {
  return <p className="rounded-lg border border-rose-400/20 bg-rose-400/5 px-3 py-2 text-sm text-rose-200" role="alert">{children}</p>;
}

export function LoginPage({ onSignedIn }: { onSignedIn: () => void }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const oidc = useQuery({ queryKey: ["oidc-status"], queryFn: () => request<{ configured: boolean }>("/auth/oidc/status"), retry: false });

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      await request("/auth/local/login", "POST", { username, password });
      setPassword("");
      onSignedIn();
    } catch (cause) {
      setError(cause instanceof APIError ? cause.message : "Rivergate could not complete sign-in.");
    } finally {
      setBusy(false);
    }
  }

  const localForm = <form className="mt-7 grid gap-4" onSubmit={submit}>
    <label className="grid gap-1.5 text-sm text-slate-300">
      Username
      <input autoComplete="username" className="rounded-lg border border-white/10 bg-black/20 px-3 py-2.5 text-white outline-none focus:border-cyan-200/50" onChange={(event) => setUsername(event.target.value)} required value={username} />
    </label>
    <label className="grid gap-1.5 text-sm text-slate-300">
      Password
      <input autoComplete="current-password" className="rounded-lg border border-white/10 bg-black/20 px-3 py-2.5 text-white outline-none focus:border-cyan-200/50" onChange={(event) => setPassword(event.target.value)} required type="password" value={password} />
    </label>
    {error && <FormError>{error}</FormError>}
    <button className="rounded-lg bg-cyan-300 px-4 py-2.5 text-sm font-semibold text-slate-950 disabled:opacity-50" disabled={busy} type="submit">
      {busy ? "Signing in…" : oidc.data?.configured ? "Sign in with local recovery" : "Sign in with local bootstrap account"}
    </button>
  </form>;

  return (
    <AuthFrame title="Sign in to Rivergate">
      <p className="mt-2 text-sm leading-6 text-slate-400">Keycloak is used for normal sign-in after setup. Local password login is for initial setup and explicitly activated recovery.</p>
      {oidc.data?.configured ? <>
        <a className="mt-7 block rounded-lg bg-cyan-300 px-4 py-2.5 text-center text-sm font-semibold text-slate-950 hover:bg-cyan-200" href={`${API_ORIGIN}/auth/oidc/login`}>Continue with Keycloak</a>
        <details className="mt-5 rounded-xl border border-white/10 p-4">
          <summary className="cursor-pointer text-sm text-slate-300">Local recovery sign-in</summary>
          {localForm}
        </details>
      </> : <>
        {localForm}
        <p className="mt-5 rounded-lg border border-white/8 px-3 py-2.5 text-center text-xs text-slate-500">{oidc.isPending ? "Checking OIDC availability…" : "OIDC sign-in is not configured"}</p>
      </>}
      {oidc.isError && <p className="mt-3 text-xs text-slate-500" role="status">Rivergate could not check OIDC availability. Local sign-in remains available.</p>}
      {!oidc.data?.configured && <p className="mt-5 text-xs leading-5 text-slate-500">The local bootstrap administrator can configure OIDC from Platform administration after the first password change.</p>}
    </AuthFrame>
  );
}

export function PasswordChangePage({ onComplete }: { onComplete: () => void }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    if (next !== confirm) {
      setError("The new passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      await request<void>("/auth/local/password", "POST", { current_password: current, new_password: next });
      setCurrent("");
      setNext("");
      setConfirm("");
      onComplete();
    } catch (cause) {
      setError(cause instanceof APIError ? cause.message : "Rivergate could not change the password.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthFrame title="Set a new administrator password">
      <p className="mt-2 text-sm leading-6 text-slate-400">The initial password is for setup only. Choose a unique password with at least 12 characters.</p>
      <form className="mt-7 grid gap-4" onSubmit={submit}>
        <label className="grid gap-1.5 text-sm text-slate-300">Initial password<input autoComplete="current-password" className="rounded-lg border border-white/10 bg-black/20 px-3 py-2.5 text-white" onChange={(event) => setCurrent(event.target.value)} required type="password" value={current} /></label>
        <label className="grid gap-1.5 text-sm text-slate-300">New password<input autoComplete="new-password" className="rounded-lg border border-white/10 bg-black/20 px-3 py-2.5 text-white" minLength={12} onChange={(event) => setNext(event.target.value)} required type="password" value={next} /></label>
        <label className="grid gap-1.5 text-sm text-slate-300">Confirm new password<input autoComplete="new-password" className="rounded-lg border border-white/10 bg-black/20 px-3 py-2.5 text-white" minLength={12} onChange={(event) => setConfirm(event.target.value)} required type="password" value={confirm} /></label>
        {error && <FormError>{error}</FormError>}
        <button className="rounded-lg bg-cyan-300 px-4 py-2.5 text-sm font-semibold text-slate-950 disabled:opacity-50" disabled={busy} type="submit">{busy ? "Updating…" : "Change password"}</button>
      </form>
    </AuthFrame>
  );
}
