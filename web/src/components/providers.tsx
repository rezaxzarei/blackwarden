"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createBlackwardenClient } from "@/lib/api-client";
import type { BootstrapPayload, CurrentUser, LoginPayload } from "@/lib/types";

const TOKEN_STORAGE_KEY = "blackwarden_access_token";
const API_URL_STORAGE_KEY = "blackwarden_api_url";

interface AppAuthContextValue {
  theme: "dark" | "light";
  toggleTheme: () => void;
  apiBaseUrl: string;
  setApiBaseUrl: (url: string) => void;
  accessToken: string | null;
  currentUser: CurrentUser | null;
  isAuthenticated: boolean;
  isAuthReady: boolean;
  signIn: (payload: LoginPayload, baseUrlOverride?: string) => Promise<void>;
  bootstrapOrganization: (payload: BootstrapPayload, baseUrlOverride?: string) => Promise<string>;
  signOut: () => Promise<void>;
}

const AppAuthContext = createContext<AppAuthContextValue | null>(null);

export function useAppPreferences(): AppAuthContextValue {
  const ctx = useContext(AppAuthContext);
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
          queries: { staleTime: 20_000, retry: 0 },
        },
      })
  );
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [apiBaseUrl, setApiBaseUrlState] = useState<string>(
    process.env.NEXT_PUBLIC_BLACKWARDEN_API_URL ?? "http://127.0.0.1:8000"
  );
  const [accessToken, setAccessToken] = useState<string | null>(null);
  const [currentUser, setCurrentUser] = useState<CurrentUser | null>(null);
  const [isAuthReady, setIsAuthReady] = useState<boolean>(false);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "dark") {
      root.classList.add("dark");
    } else {
      root.classList.remove("dark");
    }
  }, [theme]);

  const setApiBaseUrl = useCallback((url: string) => {
    const cleaned = url.trim().replace(/\/+$/, "");
    setApiBaseUrlState(cleaned);
    if (typeof window !== "undefined") {
      window.sessionStorage.setItem(API_URL_STORAGE_KEY, cleaned);
    }
  }, []);

  // Hydrate stored session token & validate against /api/v1/auth/me
  useEffect(() => {
    if (typeof window === "undefined") return;
    const savedUrl = window.sessionStorage.getItem(API_URL_STORAGE_KEY);
    const effectiveUrl = savedUrl || apiBaseUrl;
    if (savedUrl) setApiBaseUrlState(savedUrl);

    const savedToken = window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
    if (!savedToken) {
      setIsAuthReady(true);
      return;
    }

    const client = createBlackwardenClient({ baseUrl: effectiveUrl, accessToken: savedToken });
    client
      .getCurrentUser()
      .then((user) => {
        setAccessToken(savedToken);
        setCurrentUser(user);
      })
      .catch(() => {
        window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
        setAccessToken(null);
        setCurrentUser(null);
      })
      .finally(() => setIsAuthReady(true));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const signIn = useCallback(
    async (payload: LoginPayload, baseUrlOverride?: string) => {
      const targetUrl = (baseUrlOverride ?? apiBaseUrl).trim().replace(/\/+$/, "");
      setApiBaseUrl(targetUrl);
      const client = createBlackwardenClient({ baseUrl: targetUrl });
      const { access_token } = await client.login(payload);
      const authedClient = createBlackwardenClient({
        baseUrl: targetUrl,
        accessToken: access_token,
      });
      const me = await authedClient.getCurrentUser();
      if (typeof window !== "undefined") {
        window.sessionStorage.setItem(TOKEN_STORAGE_KEY, access_token);
      }
      setAccessToken(access_token);
      setCurrentUser(me);
      queryClient.clear();
    },
    [apiBaseUrl, setApiBaseUrl, queryClient]
  );

  const bootstrapOrganization = useCallback(
    async (payload: BootstrapPayload, baseUrlOverride?: string): Promise<string> => {
      const targetUrl = (baseUrlOverride ?? apiBaseUrl).trim().replace(/\/+$/, "");
      setApiBaseUrl(targetUrl);
      const client = createBlackwardenClient({ baseUrl: targetUrl });
      const res = await client.bootstrap(payload);
      const authedClient = createBlackwardenClient({
        baseUrl: targetUrl,
        accessToken: res.access_token,
      });
      const me = await authedClient.getCurrentUser();
      if (typeof window !== "undefined") {
        window.sessionStorage.setItem(TOKEN_STORAGE_KEY, res.access_token);
      }
      setAccessToken(res.access_token);
      setCurrentUser(me);
      queryClient.clear();
      return res.organization_id;
    },
    [apiBaseUrl, setApiBaseUrl, queryClient]
  );

  const signOut = useCallback(async () => {
    if (accessToken) {
      try {
        const client = createBlackwardenClient({ baseUrl: apiBaseUrl, accessToken });
        await client.logout();
      } catch {
        // Proceed with local session teardown even if server is unreachable
      }
    }
    if (typeof window !== "undefined") {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
    setAccessToken(null);
    setCurrentUser(null);
    queryClient.clear();
  }, [accessToken, apiBaseUrl, queryClient]);

  const toggleTheme = () => setTheme((prev) => (prev === "dark" ? "light" : "dark"));

  return (
    <QueryClientProvider client={queryClient}>
      <AppAuthContext.Provider
        value={{
          theme,
          toggleTheme,
          apiBaseUrl,
          setApiBaseUrl,
          accessToken,
          currentUser,
          isAuthenticated: Boolean(accessToken && currentUser),
          isAuthReady,
          signIn,
          bootstrapOrganization,
          signOut,
        }}
      >
        {children}
      </AppAuthContext.Provider>
    </QueryClientProvider>
  );
}
