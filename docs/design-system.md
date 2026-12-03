# Rhenium Mail Gateway: Visual Identity and Design System

**Status:** as built in v0.1.0
**Assets:** `web/assets/logo-mark.svg` · `web/assets/logo-dark.svg` · `web/assets/logo-light.svg` · `docs/assets/banner-github.svg`
**Previews:** [`docs/assets/design-preview-dark.png`](assets/design-preview-dark.png) · [`docs/assets/design-preview-light.png`](assets/design-preview-light.png)

![Dashboard preview, dark theme](assets/design-preview-dark.png)

---

## 1. Concept: refractory metal, one controlled path

Rhenium is one of the densest and most heat-resistant metals, it crystallizes in a hexagonal close-packed lattice, and it is alloyed into components that have to survive extreme conditions. The product does the equivalent job for mail: it sits between many fallible internal systems and the outside world, and it lets traffic out through exactly one hardened, observable path.

The identity follows from that:

- **Material, not decoration.** Neutrals are cool steel tones ("Gunmetal" in dark mode, "Alloy" in light mode). Surfaces are separated by tone and hairlines, not shadows or gradients.
- **Color means state.** In data views, saturated color is reserved for delivery and protection status. An operator scanning a table sees problems before reading a word.
- **One accent, spent carefully.** "Arc" cyan, the color of an electric arc across a refractory electrode, marks the single egress path in the logo and, in the product, only what is interactive or live: the active navigation item, primary actions, links, focus rings and the throughput line.
- **The hexagon is a signal, not a pattern.** It appears in the mark, in the quarantine/breaker status glyph and in topology nodes. Nowhere else.

---

## 2. Logo

### 2.1 The mark

A hexagonal perimeter (the rhenium lattice; a hardened boundary). Two inbound paths enter from the left vertices and converge on a sealed hub. One path leaves, in Arc cyan, through the only opening in the perimeter. It reads as "many internal sources, one controlled exit", which is what the product does.

| Element | Geometry (hexagon circumradius *r* = 26 units) |
|---|---|
| Perimeter | Pointy-top hexagon, stroke 5, mitered joins, opening of ±6.5 on the right edge |
| Inbound paths | From the upper-left and lower-left vertices toward the centre, stopping 2.4 units short of the hub |
| Hub | Pointy-top hexagon, *r* = 6.5, Arc |
| Egress | 5-unit bar from the hub through the opening, extending 7.5 units beyond the perimeter, Arc |

Everything scales from *r*, so the mark is identical in proportion from 16 px to banner size.

### 2.2 Wordmark

`RHENIUM` is drawn as custom monoline capitals on a 100-unit cap height with a 17-unit stroke: square, machined terminals (strokes are clipped to the cap box), a round R bowl and U, and the M's vertex stopping at 72 % of cap height. The stroke-to-cap ratio matches the mark's stroke-to-size ratio, so mark and wordmark read as one object. The descriptor "Mail Gateway" is set in Fira Sans Medium and outlined, so no asset depends on installed fonts.

### 2.3 Files

| File | Use | Notes |
|---|---|---|
| `logo-mark.svg` | Favicon, app icon, collapsed navigation | Mark on a Gunmetal rounded tile (64 × 64, radius 14), so it reads on light and dark browser chrome. |
| `logo-dark.svg` | Header/sidebar on dark surfaces | Transparent background. Wordmark Platinum `#E6ECF2`, perimeter Alloy 300 `#A7B6C5`, egress Arc 300 `#4CC7EA`, descriptor `#A9B6C3`. |
| `logo-light.svg` | Header/sidebar on light surfaces | Transparent background. Wordmark Ink `#121A22`, perimeter Alloy 600 `#55687B`, egress Arc 600 `#0A82AA`, descriptor `#47566A`. |
| `banner-github.svg` | README hero (1280 × 400) | Lockup, value statement, capability tags, and a topology diagram: five internal systems converging on the gateway with one Arc path to the upstream smart host. |

All four are plain SVG 1.1 with `<title>`/`<desc>`, no scripts, no external references, no embedded fonts or raster images.

### 2.4 Usage rules

- Clear space around the lockup: at least the hub-to-perimeter distance (≈ 0.4 *r*) on all sides.
- Minimum sizes: mark 16 px; horizontal lockup 120 px wide.
- Do not recolor the egress path; it is always Arc. On single-color reproduction (print, embossing) the whole mark goes to one color.
- Do not rotate, outline, add effects, or place the transparent lockups on busy imagery.

---

## 3. Color

### 3.1 Core palette

| Name | Hex | Role |
|---|---|---|
| Gunmetal | `#131A22` | Dark canvas; logo tile; banner background |
| Platinum | `#E6ECF2` | Primary text on dark; wordmark on dark |
| Alloy 300 / Alloy 600 | `#A7B6C5` / `#55687B` | Mark perimeter on dark / light; steel neutrals |
| Arc 300 / Arc 600 / Arc 700 | `#4CC7EA` / `#0A82AA` / `#066E96` | Accent on dark / accent graphics on light / accent text and fills on light |
| Ink | `#121A22` | Primary text on light |

### 3.2 Theme tokens

Dark is the default; light is a user preference persisted per account.

| Token | Dark | Light | Use |
|---|---|---|---|
| `--rh-canvas` | `#131A22` | `#EEF2F5` | Page background |
| `--rh-surface-1` | `#18212B` | `#FFFFFF` | Navigation, top bar, panels |
| `--rh-surface-2` | `#1E2833` | `#F6F8FA` | Table headers, inputs, selected navigation item |
| `--rh-surface-3` | `#263240` | `#E7ECF1` | Hover, menus, pressed segments |
| `--rh-border` | `#2C3845` | `#D3DBE3` | Hairline dividers (decorative) |
| `--rh-border-control` | `#647487` | `#7B8A9B` | Edges of inputs, buttons, segmented controls (≥ 3:1) |
| `--rh-text-1` | `#E6ECF2` | `#121A22` | Primary text |
| `--rh-text-2` | `#A9B6C3` | `#3F4C59` | Secondary text, table headers, labels |
| `--rh-text-3` | `#93A0AE` | `#5A6775` | Metadata, axis labels, hints |
| `--rh-arc` | `#4CC7EA` | `#066E96` | Links, primary buttons, focus ring, active navigation, live series |
| `--rh-on-arc` | `#08202A` | `#FFFFFF` | Text on Arc fills |

### 3.3 Status colors

Status is never conveyed by color alone: every state has a distinct glyph and a text label.

| State | Glyph | Dark | Light | Used for |
|---|---|---|---|---|
| Success | ● filled dot | `#4CCB8F` | `#12784A` | Delivered, upstream up, 2xx replies |
| Warning | ◐ half dot | `#E9B44C` | `#8F5600` | Deferred, half-open breaker, 4xx replies, security exceptions |
| Danger | ✕ cross | `#F5777A` | `#C02F37` | Failed, rejected, DLQ, upstream down, 5xx replies |
| Quarantine | ⬢ hexagon | `#B593F7` | `#6E43C9` | Open circuit breaker, quarantined mail |
| Neutral | ○ ring | `#97A6B6` | `#566677` | Queued, sandboxed, unknown |

Status pills use the status color for text and glyph on a tint of the same color (14 % in dark mode, 10 % in light mode) over the surface.

### 3.4 Verified contrast (WCAG 2.2)

Computed with the WCAG relative-luminance formula. All body-text pairs meet AA (4.5:1); control boundaries and focus indicators meet 3:1.

| Pair | Dark | Light |
|---|---|---|
| `text-1` on `canvas` / `surface-3` | 14.7 / 10.9 | 15.6 / 14.8 |
| `text-2` on `canvas` / `surface-3` | 8.5 / 6.3 | 7.8 / 7.4 |
| `text-3` on `canvas` / `surface-3` | 6.6 / 4.9 | 5.1 / 4.9 |
| `arc` on `canvas` / `surface-3` | 8.9 / 6.6 | 5.1 / 4.8 |
| `on-arc` on `arc` (primary button) | 8.5 | 5.7 |
| `border-control` on `surface-1` | 3.4 | 3.5 |
| Status text on its own tint (lowest of the five) | 4.9 (danger) | 4.8 (success) |

---

## 4. Typography

| Role | Face | Size / line height | Weight | Notes |
|---|---|---|---|---|
| Page title | Fira Sans | 20 / 28 | 600 | One per page. |
| Panel title | Fira Sans | 15 / 22 | 600 | |
| Body, table cells | Fira Sans | 14 / 20 | 400 | Base size; dense but legible. |
| Labels, navigation, buttons | Fira Sans | 13–14 / 20 | 500 | Sentence case. |
| Metadata, hints, axis labels | Fira Sans | 12–13 / 16–18 | 400 | `text-3`. |
| Key figures (vitals strip) | Fira Sans | 24 / 32 | 600 | Unit set at 13 px in `text-3`. |
| Telemetry | System monospace stack | 12.5 / 20 | 400 | SMTP codes, IPs, CIDRs, message IDs, hostnames, addresses. |

**Why Fira.** Fira Sans was designed for legibility on small screens, has open apertures that hold up at 13–14 px in long tables, true tabular figures, and a slightly technical humanist voice that suits infrastructure without looking generic. Fira Sans is licensed under the SIL Open Font License 1.1 (`web/fonts/OFL.txt`). Telemetry uses the platform's monospace face (`ui-monospace`, Cascadia Mono, DejaVu Sans Mono, Liberation Mono), all of which have clear `0/O` and `1/l/I` forms; this keeps the embedded font payload small.

**Rules**

- `font-variant-numeric: tabular-nums` everywhere numbers appear; numeric columns right-aligned.
- Sentence case for every label, header, button and menu item. No all-caps labels, no tracked-out eyebrows.
- Telemetry values are always mono; prose about them never is.
- Fira Sans (Regular, Medium, SemiBold) is embedded (`web/fonts/*.woff`) and served from the binary; the fallback stack is `"Segoe UI", system-ui, sans-serif`. The monospace stack is `ui-monospace, "Cascadia Mono", "DejaVu Sans Mono", "Liberation Mono", monospace`.

---

## 5. Layout language

```text
┌────────────┬─────────────────────────────────────────────────────────────────┐
│ ⬡ RHENIUM  │ relay-01  (Production)              • Version 1.3.0 available  JK │  top bar 52 px
│            ├────────────────┬────────────────┬────────────────┬──────────────┤
│▌Dashboard  │ Throughput     │ Queue depth    │ Error rate     │ Breakers     │  vitals strip,
│ Delivery…  │ 412 msg/min ~~ │ 76 messages ~~ │ 0.4 %       ~~ │ 1 open  ⌐¯   │  on every page
│ Mail Queue ├────────────────┴────────────────┴────────────────┴──────────────┤
│ Relay…     │ Page title                                       [1h|6h|24h|7d] │
│ Upstream…  │ ▞ Security exception banner (only when one exists)             │
│ Protection │ ┌ Panel ──────────────────────────────────────────────────────┐ │
│ Security…  │ │ chart / table                                                │ │
│ ────────── │ └──────────────────────────────────────────────────────────────┘ │
│ System…    │ ┌ Panel ───────────────────────┐ ┌ Panel ─────────────────────┐ │
│            │ └──────────────────────────────┘ └────────────────────────────┘ │
└────────────┴─────────────────────────────────────────────────────────────────┘
 232 px rail (64 px collapsed)         fluid content, 24 px gutters, 16 px gaps
```

- **Navigation rail** (232 px, collapsible to a 64 px icon rail): Dashboard, Delivery Logs, Mail Queue, Relay Clients, Upstream & Routing, Protection Rules, Security & Audit, then a divider and System & Updates. The active item gets `surface-2` and a 3 px Arc bar on the rail edge. Protection Rules shows a count when breakers are open.
- **Top bar:** instance name and an environment label (configurable: Production, Staging, Test), the update indicator when a newer release exists, and the user menu with role.
- **Vitals strip:** throughput, queue depth, error rate and active circuit breakers with 30-minute sparklines, visible on every page so an operator working in Relay Clients still sees a breaker trip. This strip is the product's signature element.
- **Content:** left-aligned, fluid width for tables and charts; forms constrained to 720 px. 8 px spacing grid with 4 px half-steps.
- **Panels:** `surface-1`, 1 px `border`, 6 px radius, no shadow. Header row with title, optional legend and right-aligned metadata.
- **Radius hierarchy:** controls 4 px, panels 6 px, dialogs and drawers 10 px, pills fully rounded.
- **Detail without losing context:** selecting a table row opens a 480 px inspector drawer from the right (message detail, attempt history, client profile) instead of navigating away.
- **Elevation:** dark mode separates layers by tone only. Light mode adds a subtle shadow to overlays (menus, dialogs, drawers) only.

---

## 6. Components

| Component | Specification |
|---|---|
| Data table | 36 px rows; sticky `surface-2` header in `text-2` weight 500; hairline row dividers, no zebra striping; numeric columns right-aligned; mono for telemetry; status column uses pills; row hover `surface-3`. |
| Status pill | Glyph + label, 12.5 px / 500, tinted background (§3.3). |
| SMTP reply chip | Mono; colored by class: 2xx success, 4xx warning, 5xx danger; full reply text in a tooltip and in the inspector. |
| Buttons | Primary: Arc fill, `on-arc` text. Secondary: transparent with `border-control`. Destructive: danger text and border; confirmation dialog repeats the exact action ("Purge 37 messages"). Labels say what happens: "Retry now", "Release from quarantine", "Rotate credentials". No trailing arrows. |
| Segmented control | Range selectors (1 h, 6 h, 24 h, 7 d) and binary modes; `border-control` edges, selected segment `surface-3`. |
| Security exception banner | The only patterned surface in the product: warning tint, warning border, and an 8 px diagonal hazard band on the leading edge. Used exclusively for active security exceptions (plaintext client, disabled upstream certificate verification, MFA not enforced). Always names the exception and links to the setting. |
| Secret field | Write-only. Shows "Configured" with the last-changed date and a "Replace" action; generated values are shown once in a copy dialog with an explicit "I have stored this" confirmation. |
| DNS record block | Mono, zone-file form and single-value form with copy buttons; verification status beside it. |
| Toast | Bottom right, `surface-3`, 6 s, dismissible; uses the same verb as the action ("Credentials rotated."). Errors stay until dismissed. |
| Empty state | One sentence saying what belongs here and one primary action ("No relay clients yet. Add a relay client to let an internal system submit mail."). |
| Charts | First-party SVG. Throughput: Arc line with a 10 % Arc area; deferred and failed as warning and danger lines. Queue states as stacked areas (queued neutral, deferred warning, quarantined violet, DLQ danger). Gridlines in `border`, axis labels 12 px `text-3`. Each chart has a "View as table" toggle. |

---

## 7. Iconography

First-party SVG sprite (`web/assets/icons.svg`) on a 20 px grid, 1.5 px stroke, square caps and mitered joins to match the mark, `currentColor` only. No icon fonts. Icons always accompany a text label except in the collapsed rail, where they carry `aria-label` and a tooltip.

---

## 8. Motion

- 120 ms for hover and press feedback; 180 ms ease-out for drawers, dialogs and menus. Motion responds to the user's action and shows what changed.
- One unprompted moment: when a circuit breaker opens, the breaker figure in the vitals strip transitions to the quarantine color once. Nothing else animates on its own.
- `prefers-reduced-motion: reduce` disables all transitions.

---

## 9. Writing in the interface

- Sentence case; plain verbs; one job per element.
- Name things by what operators recognize: "relay client", "upstream", "route", "quarantine", not internal type names.
- Errors state what happened and how to fix it, with the SMTP code when there is one: "Primary relay refused authentication (535 5.7.8). Check the username and password for this upstream."
- Neutral enterprise examples in placeholders and defaults: Hypervisor Cluster, Storage Array, Edge Firewall, Monitoring Engine, ERP Application; `example.com` domains; RFC 5737 / RFC 1918 addresses.

---

## 10. Accessibility

WCAG 2.2 AA as the floor: contrast verified in §3.4; visible focus (2 px Arc ring with 2 px offset) on every interactive element; full keyboard operation including tables and the inspector drawer; skip link; landmarks and table semantics; live regions for toasts and the vitals strip (polite, rate-limited); charts with tabular alternatives; color never the only carrier of meaning.

---

## 11. Implementation notes

- Tokens live in `web/app.css` as custom properties under `:root[data-theme="dark"]` (default) and `:root[data-theme="light"]`; status tints use `color-mix()`.
- The theme preference is applied before first paint by `web/theme.js`, an external classic script that reads the stored preference, avoiding a flash of the wrong theme without any inline script (CSP). After sign-in the user's server-side preference wins.
- The UI is plain ES modules without third-party code: `web/js/core.js` (DOM helpers, API client, overlays, forms, tables, SVG charts), `web/js/main.js` (sign-in flows, shell, vitals strip, live stream, router) and one module per section in `web/js/pages/`.
- The screenshots in `docs/assets/` are taken from a running instance in headless Chrome.
