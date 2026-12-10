/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: "class",
  content: ["./ui/index.html", "./ui/app.js"],
  theme: {
    extend: {
      colors: {
        proton: {
          500: "#6D4AFF",
          600: "#5C37EE",
          400: "#8F73FF",
        },
        obsidian: {
          950: "#0C0E13",
          900: "#111318",
          850: "#171920",
          800: "#1D1F27",
          700: "#2A2D39",
        },
      },
      fontFamily: {
        sans: ["Inter", "Segoe UI", "Tahoma", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "Cascadia Code", "Consolas", "ui-monospace", "monospace"],
      },
    },
  },
  plugins: [],
};
