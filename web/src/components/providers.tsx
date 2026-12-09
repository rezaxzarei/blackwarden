"use client";

import React, { createContext, useContext, useEffect, useState } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

interface AppPreferencesContextValue {
  theme: "dark" | "light";
  toggleTheme: () => void;
  demoMode: boolean;
  setDemoMode: (val: boolean) => void;
  apiBaseUrl: string;
  setApiBaseUrl: (url: string) => void;
  accessToken: string | null;
  setAccessToken: (token: string | null) => void;
}

const AppPreferencesContext = createContext<AppPreferencesContextValue | null>(null);

export function useAppPreferences(): AppPreferencesContextValue {
  const ctx = useContext(AppPreferencesContext);
  if (!ctx) {
    throw new Error("useAppPreferences must be used within Providers");
  }
  return ctx;
}

export function Providers({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: { staleTime: 30_000, retry: 1 },
        },
      })
  );
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [demoMode, setDemoMode] = useState<boolean>(true);
  const [apiBaseUrl, setApiBaseUrl] = useState<string>(
    process.env.NEXT_PUBLIC_BLACKWARDEN_API_URL ?? "http://127.0.0.1:8000"
  );
  const [accessToken, setAccessToken] = useState<string | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "dark") {
      root.classList.add("dark");
    } else {
      root.classList.remove("dark");
    }
  }, [theme]);

  const toggleTheme = () => setTheme((prev) => (prev === "dark" ? "light" : "dark"));

  return (
    <QueryClientProvider client={queryClient}>
      <AppPreferencesContext.Provider
        value={{
          theme,
          toggleTheme,
          demoMode,
          setDemoMode,
          apiBaseUrl,
          setApiBaseUrl,
          accessToken,
          setAccessToken,
        }}
      >
        {children}
      </AppPreferencesContext.Provider>
    </QueryClientProvider>
  );
}
