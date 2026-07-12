import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { VitePWA } from "vite-plugin-pwa";
import { fileURLToPath, URL } from "node:url";
export default defineConfig({
    plugins: [
        react(),
        VitePWA({
            registerType: "autoUpdate",
            includeAssets: ["favicon.svg"],
            manifest: {
                name: "AutoAudit Frontend",
                short_name: "AutoAudit",
                description: "AI-powered smart contract security audit workspace",
                theme_color: "#1A202C",
                background_color: "#1A202C",
                display: "standalone",
                start_url: "/",
                icons: [{ src: "/icon.svg", sizes: "any", type: "image/svg+xml" }]
            }
        })
    ],
    server: { port: 5173 },
    resolve: {
        alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) }
    }
});
