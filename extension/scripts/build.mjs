// Copy the extension sources next to the wasm-bindgen output in dist/.
import { cpSync, mkdirSync } from "node:fs";
mkdirSync("dist", { recursive: true });
cpSync("manifest.json", "dist/manifest.json");
cpSync("src", "dist/src", { recursive: true });
cpSync("icons", "dist/icons", { recursive: true });
console.log("built dist/ (load it as an unpacked extension)");
