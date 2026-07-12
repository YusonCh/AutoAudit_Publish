/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        brand: { light: "#4299E1", dark: "#667EEA" },
        surface: { light: "#FFFFFF", dark: "#2D3748" },
        bg: { light: "#F7FAFC", dark: "#1A202C" },
        text: {
          light: "#2D3748",
          dark: "#E2E8F0",
          mutedLight: "#718096",
          mutedDark: "#A0AEC0"
        },
        success: "#38A169",
        warning: "#ED8936",
        danger: "#F56565"
      },
      borderRadius: { "app-sm": "8px", "app-md": "12px", "app-lg": "16px" },
      boxShadow: {
        "app-soft": "0 2px 4px rgba(0,0,0,0.05)",
        "app-card": "0 4px 12px rgba(0,0,0,0.08)",
        "app-float": "0 10px 25px rgba(0,0,0,0.15)"
      },
      transitionTimingFunction: { smooth: "cubic-bezier(0.4,0,0.2,1)" },
      fontFamily: { code: ["Fira Code", "monospace"] }
    }
  },
  plugins: []
};
