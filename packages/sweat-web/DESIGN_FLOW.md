# Sweat Web Design-Flow Contract (`DESIGN_FLOW.md`)

This document defines the shared design-flow discipline enforced across every local Sweat application scaffolded or audited by `sweat-web`. Both human developers and AI coding agents follow the same contract so changing a single `design.toml` updates visual identity across every app without drift, regressions, or XSS vulnerabilities.

## 1. Single Source of Truth (`design.toml`)

Every visual decision originates in `design.toml`:

1. **Inheritance (`extends`)**: Start from a verified preset (`studio-dark`, `editorial`, or `high-contrast`) and override only what differs.
2. **Semantic Colors (`[colors]` + optional `[colors.alt]`)**: Define roles (`bg_canvas`, `bg_surface`, `bg_elevated`, `bg_hover`, `bg_active`, `border_subtle`, `border_strong`, `border_focus`, `text_primary`, `text_muted`, `accent`, `accent_hover`, `accent_text`, `danger`, `danger_bg`, `warning`, `warning_bg`, `success`, `success_bg`, `info`) as strict `#RGB` or `#RRGGBB` hex literals.
3. **Accessibility Gate (`meta.min_contrast`)**: All 15 semantic foreground/background pairs are automatically checked via WCAG 2.1 sRGB relative luminance (`>= 4.5:1` for AA text, `>= 7.0:1` for AAA high-contrast text, `>= 3.0:1` for UI graphics/focus rings).
4. **Typography, Spacing, Radii, Elevation, Motion, Layout**: Controlled exclusively via `[typography]`, `[spacing]`, `[radii]`, `[elevation]`, `[motion]`, and `[layout]`. String tokens are sanitized against CSS injection (`;`, `{`, `}`, `<`, `>`, `url(`, `expression(`, `@import`).
5. **Deterministic Fingerprint**: `DesignSystem.fingerprint()` computes the first 16 hex chars of `BLAKE3(to_css())` for `ETag`, cache-busting `?v=<hash>`, and `SW007` drift checks.

## 2. Automatic Performance Tiers (Inspired by `blood-web`)

- **Tier 0 (`RenderTier.static_zero_js`)**: Ships **0 bytes of JavaScript** and emits `Content-Security-Policy: ... script-src 'none'`. Semantic `<details>` modals/drawers, skip links, forms, and `:focus-visible` outlines work natively.
- **Tier 1 (`RenderTier.progressive_live`)**: Adds only a ~1.2 KB external `/assets/sweat-live.js` under strict `script-src 'self'` (zero `unsafe-inline` scripts). Updates `[data-sw-sse]` `LiveRegion` elements via `textContent` (never `innerHTML`) and wires `[data-sw-theme-toggle]`.

## 3. Component & Landmark Discipline

- Wrap every page in `sweat_web.components.app_shell(...)` to guarantee:
  - Keyboard `<a class="sw-skip-link" href="#sw-main">`
  - Landmarks: `<header class="sw-topbar">`, `<nav class="sw-sidebar" aria-label="Primary navigation">`, `<main id="sw-main">`, `<footer class="sw-footer">`
  - Synchronized `data-theme` and `data-design-hash` attributes on `<html>`
- Compose screens from `page_header`, `section`, `grid`, `stack`, `row`, `card`, `stat_tile`, `data_table`, `form`, `field`, `text_input`, `select_input`, `button`, `link_button`, `badge`, `alert`, `modal`, `drawer`, `empty_state`, and `live_region`.
- Never construct raw HTML via string concatenation; use `HtmlBuf` for custom semantic elements so text, attribute values, and URLs pass through `escape_html_into` and `SafeUrl`.

## 4. Self-Correcting Audit Rules (`sweat-web audit`)

| Code | Severity | Rule | Fix |
|---|---|---|---|
| `SW001` | error | Missing/invalid `design.toml` or WCAG contrast failure | Update failing color pair in `design.toml` and verify with `sweat-web validate` |
| `SW002` | error | Hardcoded `#RGB`/`#RRGGBB`/`rgb()`/`hsl()` literal in app `src/*.swt` | Replace with semantic component classes / `--sw-*` tokens in `design.toml` |
| `SW003` | error | Raw HTML tag string, `<script`, `javascript:`, inline `on*=` handler, `innerHTML` | Use `HtmlBuf` and `sweat_web.components` |
| `SW004` | error | `unsafe` block/fn in app source or missing `"unsafe": "forbid"` in `sweat.json` | Remove `unsafe` and enable `"lints": { "unsafe": "forbid" }` |
| `SW005` | error | No `app_shell(...)` landmark wrapper in `src/` | Render pages through `sweat_web.components.app_shell` |
| `SW006` | warning | Inline `style="..."` attribute in app source | Style through design tokens and component classes |
| `SW007` | warning | `design.toml` hash differs from generated `src/design_tokens.swt` | Run `sweat-web sync-design <app-dir> --design <app-dir>/design.toml` |
| `SW008` | warning | Missing `AGENTS.md` or `DESIGN_CONTRACT.md` | Run `sweat-web sync-design` to regenerate agent & design contracts |

## 5. Non-Destructive Sync Workflow

1. Edit your shared `design.toml`.
2. Preview changes live: `sweat-web preview --design path/to/design.toml` (edits hot-reload automatically!).
3. Propagate across apps: `sweat-web sync-design <app-dir> --design path/to/design.toml`.
   - Updates `design.toml`, generated `src/design_tokens.swt` (header-protected), `AGENTS.md`, and `DESIGN_CONTRACT.md`.
   - **Never** overwrites handwritten business logic (`src/main.swt` or custom modules).
4. Verify: `sweat-web audit <app-dir> --json && sweat test <app-dir> --check-leaks`.
