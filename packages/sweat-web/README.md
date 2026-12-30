# Sweat Web v2 (`packages/sweat-web`)

**Full-Stack Zero-Libc Web Framework, Modifiable Design Language, Tier-0/1/2 Freestanding WASM Islands, Compact 56B Arena VDOM + `O(M log M)` LIS Reconciler, VDOM-Free `slots`, State-Preserving WASM HMR, Dirty-Spring `motion`, Client Router + Lazy `Cmd`, Media Bridges, SSG & Cloudflare Worker / WinterCG Edge Adapter.**

Zero-libc, 100% `@forbid(unsafe)`, low-memory (`std.strings.Builder`, bounded `std.fs.read_bounded`, atomic `std.fs.atomic_write`), security-first by construction. Achieves full `blood-web` v4 capability parity while preserving Sweat's unique single-source design-system advantage (`design.scfg`/`design.toml`, WCAG 2.1 contrast audit, 1:1 `packages/sweat-ui` `ThemeTokens` parity, and `SW001`–`SW008` self-correcting design-flow linter).

## Quickstart

Build the `sweat-web` CLI binary and run leak-checked unit tests:

```sh
./build/sweat-stage2 test packages/sweat-web --check-leaks --report-allocs
./build/sweat-stage2 build packages/sweat-web --release --strip --forbid-unsafe -o build/sweat-web
```

Inspect built-in WCAG-verified presets, start the live Design Showcase, generate a static site, or emit a Cloudflare Worker edge bundle:

```sh
./build/sweat-web presets
./build/sweat-web preview --preset studio-dark --port 8080
./build/sweat-web ssg --out dist --base-url https://example.sweat.sh --design packages/sweat-web/templates/design.scfg
./build/sweat-web edge --out edge-dist --name my-worker --design packages/sweat-web/templates/design.scfg --tier 2
```

Scaffold a Tier-2 WASM Island app pre-wired to `design.scfg` + AI agent contract:

```sh
./build/sweat-web new my-island-app --tier 2 --design packages/sweat-web/templates/design.scfg
./build/sweat-web build-island my-island-app/islands/counter.swt --out my-island-app/assets/islands
./build/sweat-web dev --design my-island-app/design.scfg --islands my-island-app/islands --port 8080
./build/sweat-web audit my-island-app --json
```

## Progressive Tier Architecture

| Tier | Runtime | CSP `script-src` | Use Case |
|---|---|---|---|
| **Tier 0** (`static_zero_js`) | `0 B JS`, `0 B WASM` | `script-src 'none'` | Pure static HTML/CSS documents & `<details>` modals/drawers |
| **Tier 1** (`progressive_live`) | `/assets/sweat-live.js` (~0.8 KB) | `script-src 'self'` | SSE LiveRegions & light/dark theme toggle (`textContent`-only) |
| **Tier 2** (`wasm_islands`) | `/assets/sweat-island.js` (~2.3 KB gz), `/assets/sweat-slots.js` (~1.2 KB gz), or `/assets/sweat-v2.js` + `<sw-island>` | `script-src 'self' 'wasm-unsafe-eval'` | Freestanding `@forbid(unsafe)` Sweat `wasm32` islands (VDOM, VDOM-free `slots`, HMR, motion, media) |

## Architecture

| Module | Role |
|---|---|
| `sweat_web.design` | Single-source `design.scfg`/`design.toml` parser (`std.scfg`/`std.toml`), preset inheritance (`studio-dark`, `editorial`, `high-contrast`), CSS-injection guards, WCAG 2.1 contrast validator, deterministic `:root { --sw-... }` CSS emitter, JSON + Sweat UI `ThemeTokens` emitter, and 16-hex BLAKE3 content fingerprint. |
| `sweat_web.html` | Sealed `SafeText`, `SafeHtml`, and `SafeUrl` (blocks `javascript:`, `vbscript:`, `data:`, control chars), single-pass `HtmlBuf`, strict CSP & security headers, and automatic Tier 0 / Tier 1 / Tier 2 HTML5 document emission (`infer_render_tier`, `render_document_auto`). |
| `sweat_web.swop` | Compact LEB128 binary DOM-patch wire format (`SwopWriter`, `decode_swop`) with deduplicated string interning table and 9 safe allowlisted opcodes. |
| `sweat_web.vdom` | Compact 56B flat arena `VTree`/`VNode`, zero-marker SSR rendering & structural DOM adoption (`VP_SPLIT_TEXT`, zero `<!--marker-->` clutter), exact `O(M log M)` LIS keyed reconciler (`compute_lis_indices`), `View.memo` O(1) subtree skipping, automatic static template cloning (`VP_DEFINE_TEMPLATE` + `VP_CLONE_TEMPLATE`), and SWOP v2 (`SWO\x02`) wire codec. |
| `sweat_web.slots` | VDOM-free reactive `SlotTree` (64-bit dirty bitmask) & `SlotPatchWriter` (`SWS\x01`) for ultra-small freestanding `wasm32` islands (`render_slots_counter_island_swt`) + standalone `SWEAT_SLOTS_JS`. |
| `sweat_web.hmr` | Checksummed named-field state serialization (`StateSnapshot`, `SWH\x01`), schema migration & fallback validation (`HmrRestoreOutcome`), `HmrEnvelope`, and `sw_snapshot`/`sw_restore` ABI bridge. |
| `sweat_web.motion` | Dirty-spring damped harmonic physics (`Spring`, `Spring2D`, `FollowChain`, enter/exit `Presence` with mid-flight interruption & `reduced_motion` instant snap) + binary `MotionPatchWriter` (`SWA\x01`). |
| `sweat_web.client` | Declarative History/Hash `ClientRouter` (typed `:id<int>`, `:slug<slug>`, `:name`, `*wildcard` params, open-redirect guard) + lazy declarative `Cmd` effects (`fetch`, same-origin SSE, `navigate`, timers, dirty `requestAnimationFrame`, `focus`, `SWC\x01`). |
| `sweat_web.media` | Typed binary command bridges (`SWM\x01`) for Canvas2D (`Canvas2dEncoder`), WebGL2 (`WebGl2Encoder`), and WebAudio / same-origin AudioWorklet (`WebAudioEncoder`). |
| `sweat_web.runtime_v2` | Unified XSS-hardened browser runtime (`/assets/sweat-v2.js`) executing SWOP v2 VDOM/adoption/template clones, state-preserving WASM HMR (`hotSwapIsland`), motion frames, lazy commands, and media bridges with zero `innerHTML`/`eval`. |
| `sweat_web.ssg` | Static Site Generator (`SsgSite`) emitting pre-rendered HTML routes, `sitemap.xml`, `robots.txt`, `_headers`, `ssg.manifest.json`, zero-libc `.gz` sidecars (`std.compress.gzip_compress`), and `.br` precompression hooks. |
| `sweat_web.edge` | Cloudflare Worker / WinterCG Edge Adapter (`worker.mjs` + `wrangler.toml`) with strict CSP, `Accept-Encoding` (`br`/`gzip`) negotiation, ETag/`304`, CSRF Origin checks, and freestanding Sweat `wasm32` Edge SSR (`sw_edge_handle`). |
| `sweat_web.island` | Freestanding `wasm32` `@island` builder (`build_island`, `build_islands_in_dir`) staging v1 & v2 SDK modules with zero npm/Node/Vite, auto-exporting `sw_snapshot`/`sw_restore` when defined, 16-hex BLAKE3 fingerprinting, JSON & SCFG manifests, `IslandStore`, `<sw-island>`, and `sweat-island.js`. |
| `sweat_web.components` | Composable, accessible UI primitives bound strictly to `--sw-*` tokens. |
| `sweat_web.app` | Local HTTP runtime (`LocalApp`) & `sweat-web dev` live-reload server over `std.web.App` serving `/assets/sweat-island.js`, `/assets/sweat-v2.js`, `/assets/sweat-slots.js`, BLAKE3 `.wasm` assets, and SSE live-reload. |
| `sweat_web.scaffold` | AI-ready scaffolder (`new --tier 0|1|2`) & non-destructive token propagator (`sync-design`). |
| `sweat_web.audit` | Self-correcting design-flow & security linter (`SW001`–`SW008`). |
| `sweat_web.main` | CLI binary exposing `new`, `build-island`, `dev`, `ssg`, `edge`, `sync-design`, `audit`, `preview`, `tokens`, `validate`, and `presets`. |

## CLI Reference

- `sweat-web new <app-dir> [--name PKG] [--design PATH] [--preset studio-dark|editorial|high-contrast] [--tier 0|1|2] [--kit-path PATH] [--json]`
- `sweat-web build-island <src.swt|dir> --out <dir> [--compiler PATH] [--json]`
- `sweat-web dev [--design PATH] [--preset NAME] [--islands DIR] [--out DIR] [--port PORT] [--compiler PATH]`
- `sweat-web ssg --out <dir> [--base-url URL] [--design PATH] [--preset NAME] [--islands-dist DIR] [--no-gzip] [--json]`
- `sweat-web edge --out <dir> [--name WORKER] [--design PATH] [--preset NAME] [--assets-dir DIR] [--tier 0|1|2] [--json]`
- `sweat-web sync-design <app-dir> --design <path> [--allow-contrast-warnings] [--json]`
- `sweat-web audit <app-dir> [--json]`
- `sweat-web preview [--design PATH] [--preset NAME] [--port PORT] [--once-html]`
- `sweat-web tokens [--design PATH] [--preset NAME] [--format css|json|scfg|toml|sweat-ui]`
- `sweat-web validate [--design PATH] [--preset NAME] [--json]`
- `sweat-web presets`
