// esbuild is the only bundler (spec section 8.1). Outputs local bundles into dist/.
//   node build.mjs               build shared modules + browser bundle
//   node build.mjs --shared-only build only the modules the mock service imports
//   node build.mjs --watch       rebuild the browser bundle on change

import { build, context } from "esbuild";
import { rmSync } from "node:fs";

const args = process.argv.slice(2);
const sharedOnly = args.includes("--shared-only");
const watch = args.includes("--watch");

// Shared, pure TypeScript modules are transpiled once for Node, so the mock service
// and the browser use the same contracts, identifier rules and report calculations.
await build({
  entryPoints: ["shared/contracts.ts", "shared/identifiers.ts", "shared/security-report-model.ts", "shared/route.ts", "web/engage/graph-model.ts", "web/engage/graph-layout.ts", "web/engage/chat-store.ts", "web/workspace/compare-format.ts"],
  outdir: "dist/shared",
  entryNames: "[name]",
  format: "esm",
  platform: "node",
  target: "node18",
  bundle: true,
  outExtension: { ".js": ".mjs" },
  logLevel: "warning",
});

if (!sharedOnly) {
  rmSync("dist/assets", { recursive: true, force: true });
  const options = {
    entryPoints: { app: "web/main.tsx" },
    outdir: "dist/assets",
    bundle: true,
    format: "esm",
    splitting: true,
    target: "es2022",
    jsx: "automatic",
    minify: !watch,
    sourcemap: true,
    chunkNames: "chunk-[name]-[hash]",
    define: { "process.env.NODE_ENV": watch ? '"development"' : '"production"' },
    loader: { ".woff2": "file" },
    logLevel: "info",
  };
  if (watch) {
    const ctx = await context(options);
    await ctx.watch();
    console.log("watching web/ …");
  } else {
    await build(options);
  }
}
