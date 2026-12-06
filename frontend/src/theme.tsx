// Theme preference: dark (default), light or follow the system. Stored in this browser only
// (localStorage, read before first paint by public/theme-init.js). No backend preference.
import { createContext, useContext, useEffect, type ReactNode } from "react";
import { useMediaQuery, useStoredState } from "./hooks";

export type ThemePref = "dark" | "light" | "system";
const ThemeContext = createContext<{ pref: ThemePref; resolved: "dark" | "light"; setPref: (p: ThemePref) => void }>({
  pref: "dark", resolved: "dark", setPref: () => undefined,
});
export const useTheme = () => useContext(ThemeContext);

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [pref, setPref] = useStoredState<ThemePref>("aisec.theme", "dark");
  const systemDark = useMediaQuery("(prefers-color-scheme: dark)");
  const resolved = pref === "system" ? (systemDark ? "dark" : "light") : pref;
  useEffect(() => {
    document.documentElement.classList.toggle("dark", resolved === "dark");
  }, [resolved]);
  return <ThemeContext.Provider value={{ pref, resolved, setPref }}>{children}</ThemeContext.Provider>;
}
