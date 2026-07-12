import { defineConfig, mergeConfig } from "vitest/config";
import viteConfig from "./vite.config";

export default mergeConfig(
  viteConfig,
  defineConfig({
    test: {
      // jsdom simulates the browser DOM environment.
      environment: "jsdom",

      // Globals avoid importing describe/it/expect in every test file.
      globals: true,

      // Setup file that registers jest-dom custom matchers.
      setupFiles: ["./src/test/setup.ts"],

      // Ignore CSS imports; Tailwind class names are not evaluated in tests.
      css: false,

      // Test file matching rules.
      include: ["src/**/*.{test,spec}.{ts,tsx}"],

      // Coverage configuration, active for pnpm test:coverage.
      coverage: {
        provider: "v8",
        reporter: ["text", "lcov"],
        include: ["src/**/*.{ts,tsx}"],
        exclude: [
          "src/**/*.d.ts",
          "src/**/*.test.{ts,tsx}",
          "src/**/*.spec.{ts,tsx}",
          "src/test/**",
          "src/main.tsx",
          "src/vite-env.d.ts",
        ],
      },
    },
  })
);
