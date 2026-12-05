import { useEffect, useState } from "react";
import { Moon, Sun } from "lucide-react";
import { Button } from "./ui";

export function Logo({ className = "h-9 w-auto", width = 90, height = 38 }: { className?: string; width?: number; height?: number }) {
  return (
    <>
      <img alt="Rivergate" className={`logo-dark ${className}`} height={height} src="/rivergate-lockup.svg" width={width} />
      <img alt="" aria-hidden="true" className={`logo-light ${className}`} height={height} src="/rivergate-lockup-light.svg" width={width} />
    </>
  );
}

type Theme = "dark" | "light";
const KEY = "rivergate-theme";

function currentTheme(): Theme {
  return document.documentElement.dataset.theme === "light" ? "light" : "dark";
}

export function ThemeToggle() {
  const [theme, setTheme] = useState<Theme>(currentTheme);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem(KEY, theme); } catch { /* storage unavailable: theme still applies for this session */ }
  }, [theme]);
  const next = theme === "dark" ? "light" : "dark";
  return (
    <Button aria-label={`Switch to ${next} theme`} onClick={() => setTheme(next)} title={`Switch to ${next} theme`} variant="ghost">
      {theme === "dark" ? <Sun className="size-4" aria-hidden="true" /> : <Moon className="size-4" aria-hidden="true" />}
    </Button>
  );
}
