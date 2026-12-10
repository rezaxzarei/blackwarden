import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: "class",
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        background: "oklch(var(--background-ch) / <alpha-value>)",
        foreground: "oklch(var(--foreground-ch) / <alpha-value>)",
        card: "oklch(var(--card-ch) / <alpha-value>)",
        "card-foreground": "oklch(var(--foreground-ch) / <alpha-value>)",
        popover: "oklch(var(--popover-ch) / <alpha-value>)",
        "popover-foreground": "oklch(var(--foreground-ch) / <alpha-value>)",
        sidebar: "oklch(var(--sidebar-ch) / <alpha-value>)",
        "sidebar-foreground": "oklch(var(--foreground-ch) / <alpha-value>)",
        primary: "oklch(var(--primary-ch) / <alpha-value>)",
        "primary-foreground": "oklch(var(--primary-foreground-ch) / <alpha-value>)",
        secondary: "oklch(var(--secondary-ch) / <alpha-value>)",
        "secondary-foreground": "oklch(var(--secondary-foreground-ch) / <alpha-value>)",
        muted: "oklch(var(--muted-ch) / <alpha-value>)",
        "muted-foreground": "oklch(var(--muted-foreground-ch) / <alpha-value>)",
        accent: "oklch(var(--accent-ch) / <alpha-value>)",
        "accent-foreground": "oklch(var(--accent-foreground-ch) / <alpha-value>)",
        destructive: "oklch(var(--destructive-ch) / <alpha-value>)",
        border: "oklch(var(--border-ch) / <alpha-value>)",
        "border-strong": "oklch(var(--border-strong-ch) / <alpha-value>)",
        input: "oklch(var(--input-ch) / <alpha-value>)",
        ring: "oklch(var(--ring-ch) / <alpha-value>)",
        "chart-1": "oklch(var(--chart-1-ch) / <alpha-value>)",
        "chart-2": "oklch(var(--chart-2-ch) / <alpha-value>)",
        "chart-3": "oklch(var(--chart-3-ch) / <alpha-value>)",
        "chart-4": "oklch(var(--chart-4-ch) / <alpha-value>)",
        "chart-5": "oklch(var(--chart-5-ch) / <alpha-value>)",
        /* Semantic aliases for hardware status indicators */
        canvas: "oklch(var(--background-ch) / <alpha-value>)",
        surface: "oklch(var(--card-ch) / <alpha-value>)",
        "surface-elevated": "oklch(var(--popover-ch) / <alpha-value>)",
        "led-critical": "oklch(var(--destructive-ch) / <alpha-value>)",
        "led-high": "oklch(var(--chart-3-ch) / <alpha-value>)",
        "led-ok": "oklch(var(--chart-4-ch) / <alpha-value>)",
        "led-ml": "oklch(var(--chart-2-ch) / <alpha-value>)",
      },
      fontFamily: {
        sans: ["var(--font-ibm-plex-sans)", "system-ui", "-apple-system", "sans-serif"],
        mono: ["var(--font-jetbrains-mono)", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      borderRadius: {
        chassis: "12px",
      },
    },
  },
  plugins: [],
};

export default config;
