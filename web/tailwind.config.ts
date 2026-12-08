import type { Config } from "tailwindcss";

export default {
  content: ["./src/**/*.{ts,tsx}"],
  darkMode: "class",
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Inter Variable"', "Inter", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono Variable"', '"JetBrains Mono"', '"Fira Code"', "ui-monospace", "monospace"],
      },
      colors: {
        surface: {
          DEFAULT: "rgb(9 9 11)", // zinc-950
          raised: "rgb(15 15 18)",
          overlay: "rgb(24 24 27)",
        },
        severity: {
          critical: "rgb(244 63 94)", // rose-500
          high: "rgb(251 113 133)", // rose-400
          medium: "rgb(245 158 11)", // amber-500
          low: "rgb(250 204 21)", // yellow-400
          info: "rgb(34 211 238)", // cyan-400
        },
      },
      fontSize: {
        "2xs": ["0.6875rem", { lineHeight: "1rem" }],
      },
      boxShadow: {
        glow: "0 0 0 1px rgb(34 211 238 / 0.25), 0 0 24px -4px rgb(34 211 238 / 0.35)",
        "glow-rose": "0 0 0 1px rgb(244 63 94 / 0.35), 0 0 24px -6px rgb(244 63 94 / 0.45)",
      },
      keyframes: {
        "fade-in": { from: { opacity: "0", transform: "translateY(4px)" }, to: { opacity: "1", transform: "none" } },
        "slide-in": { from: { transform: "translateX(100%)" }, to: { transform: "translateX(0)" } },
        shimmer: { "100%": { transform: "translateX(100%)" } },
      },
      animation: {
        "fade-in": "fade-in 220ms ease-out both",
        "slide-in": "slide-in 260ms cubic-bezier(0.32, 0.72, 0, 1) both",
        shimmer: "shimmer 1.6s infinite",
      },
    },
  },
  plugins: [],
} satisfies Config;
