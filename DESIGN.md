---
name: psst-secret
description: Zero-knowledge secret sharing, sealed like a bank PIN mailer and opened once by its tear strip.
colors:
  brand-primary: "#0d9488"
  brand-primary-hover: "#14b8a6"
  brand-signal: "#2dd4bf"
  on-accent: "#f7f9fc"
  seal-gold: "#d9a441"
  seal-ink: "#241a05"
  security-tint: "#7f9fd6"
  paper-light: "#f7f9fc"
  paper-100: "#e8ecf2"
  paper-200: "#dce2eb"
  carbon-300: "#c8d0dd"
  carbon-400: "#aab5c8"
  carbon-500: "#95a2b8"
  envelope-rule-strong: "#55647f"
  envelope-rule: "#3a4762"
  envelope-raised: "#2a3449"
  envelope-panel: "#212b3e"
  envelope-ground: "#161d2b"
typography:
  display:
    fontFamily: "Schibsted Grotesk, ui-sans-serif, system-ui, sans-serif"
    fontSize: "2.25rem"
    fontWeight: 700
    lineHeight: 1.1
    letterSpacing: "-0.015em"
  headline:
    fontFamily: "Schibsted Grotesk, ui-sans-serif, system-ui, sans-serif"
    fontSize: "1.5rem"
    fontWeight: 700
    lineHeight: 1.33
    letterSpacing: "-0.015em"
  title:
    fontFamily: "Schibsted Grotesk, ui-sans-serif, system-ui, sans-serif"
    fontSize: "1.25rem"
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: "-0.015em"
  figure:
    fontFamily: "Schibsted Grotesk, ui-sans-serif, system-ui, sans-serif"
    fontSize: "2.25rem"
    fontWeight: 600
    lineHeight: 1.1
    letterSpacing: "-0.015em"
    fontFeature: "tnum"
  body:
    fontFamily: "ui-sans-serif, system-ui, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.625
    fontFeature: "tnum"
  body-sm:
    fontFamily: "ui-sans-serif, system-ui, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.43
    fontFeature: "tnum"
  label:
    fontFamily: "ui-sans-serif, system-ui, sans-serif"
    fontSize: "11px"
    fontWeight: 600
    letterSpacing: "0.08em"
  seal:
    fontFamily: "ui-sans-serif, system-ui, sans-serif"
    fontSize: "11px"
    fontWeight: 700
    letterSpacing: "0.08em"
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
    fontSize: "0.875rem"
    fontWeight: 400
  link-print:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.625
rounded:
  tab: "6px"
  field: "8px"
  control: "12px"
  envelope: "16px"
  pill: "9999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "20px"
  envelope-pad-mobile: "16px"
  envelope-pad: "28px"
components:
  button-primary:
    backgroundColor: "{colors.brand-primary}"
    textColor: "{colors.on-accent}"
    rounded: "{rounded.control}"
    padding: "8px 24px"
    height: "44px"
    typography: "{typography.body}"
  button-primary-hover:
    backgroundColor: "{colors.brand-primary-hover}"
  button-primary-blocked:
    backgroundColor: "{colors.envelope-raised}"
    textColor: "{colors.carbon-400}"
  button-primary-busy:
    backgroundColor: "{colors.brand-primary}"
    textColor: "{colors.on-accent}"
  button-primary-sm:
    backgroundColor: "{colors.brand-primary}"
    textColor: "{colors.on-accent}"
    rounded: "{rounded.control}"
    padding: "6px 20px"
    height: "36px"
    typography: "{typography.body-sm}"
  button-quiet:
    backgroundColor: "{colors.envelope-raised}"
    textColor: "{colors.paper-200}"
    rounded: "{rounded.field}"
    padding: "8px 14px"
    height: "44px"
    typography: "{typography.body-sm}"
  button-quiet-hover:
    backgroundColor: "{colors.envelope-rule}"
    textColor: "{colors.paper-light}"
  button-quiet-sm:
    backgroundColor: "{colors.envelope-raised}"
    textColor: "{colors.paper-200}"
    rounded: "{rounded.field}"
    padding: "8px 14px"
    height: "36px"
    typography: "{typography.body-sm}"
  field:
    backgroundColor: "{colors.envelope-ground}"
    textColor: "{colors.paper-100}"
    rounded: "{rounded.field}"
    padding: "10px 12px"
    height: "44px"
    typography: "{typography.body-sm}"
  label:
    textColor: "{colors.carbon-400}"
    typography: "{typography.label}"
  help-tip:
    textColor: "{colors.carbon-400}"
    rounded: "{rounded.pill}"
    size: "20px"
  help-tip-open:
    textColor: "{colors.paper-light}"
  tooltip:
    backgroundColor: "{colors.envelope-raised}"
    textColor: "{colors.paper-200}"
    rounded: "{rounded.field}"
    padding: "8px 12px"
    width: "256px"
  chip-select:
    backgroundColor: "{colors.envelope-ground}"
    textColor: "{colors.paper-200}"
    rounded: "{rounded.field}"
    padding: "6px 32px"
    height: "36px"
  theme-swatch:
    backgroundColor: "{colors.envelope-raised}"
    width: "20px"
    height: "14px"
  segmented:
    backgroundColor: "{colors.envelope-ground}"
    rounded: "{rounded.control}"
    padding: "4px"
  segmented-button:
    textColor: "{colors.carbon-400}"
    rounded: "{rounded.field}"
    padding: "6px 14px"
    height: "36px"
    typography: "{typography.body-sm}"
  segmented-active:
    backgroundColor: "{colors.envelope-raised}"
    textColor: "{colors.paper-light}"
    rounded: "{rounded.field}"
    padding: "6px 14px"
    height: "36px"
  envelope:
    backgroundColor: "{colors.envelope-panel}"
    rounded: "{rounded.envelope}"
    padding: "{spacing.envelope-pad}"
  window:
    backgroundColor: "{colors.envelope-ground}"
    textColor: "{colors.paper-100}"
    rounded: "{rounded.control}"
    padding: "6px 6px 6px 12px"
    typography: "{typography.mono}"
  link-print:
    textColor: "{colors.paper-100}"
    typography: "{typography.link-print}"
  link-print-key:
    textColor: "{colors.carbon-500}"
  link-pair-view:
    backgroundColor: "{colors.envelope-ground}"
    padding: "16px"
  seal-tab:
    backgroundColor: "{colors.seal-gold}"
    textColor: "{colors.seal-ink}"
    rounded: "{rounded.tab}"
    padding: "4px 10px"
    typography: "{typography.seal}"
  tear-strip:
    backgroundColor: "{colors.seal-gold}"
    height: "14px"
  torn-edge:
    backgroundColor: "{colors.seal-gold}"
    height: "3px"
  strength-meter-segment:
    backgroundColor: "{colors.envelope-rule}"
    rounded: "{rounded.pill}"
    height: "4px"
  empty-state:
    textColor: "{colors.carbon-400}"
    rounded: "{rounded.envelope}"
    padding: "96px 24px 32px"
    typography: "{typography.body-sm}"
  stat-figure:
    textColor: "{colors.paper-200}"
    typography: "{typography.figure}"
  notice-info:
    backgroundColor: "{colors.envelope-raised}"
    textColor: "{colors.carbon-300}"
    rounded: "{rounded.control}"
    padding: "12px 16px"
  link:
    textColor: "{colors.carbon-400}"
    typography: "{typography.body-sm}"
---

# Design System: psst-secret

## Overview

**Creative North Star: "The PIN Mailer"**

Every whisper is a bank PIN mailer: a sealed security envelope in blue-grey stock, lined inside with a fine guilloché security tint, closed by a gold perforated tear strip that opens exactly once. The interface is the envelope. A visitor composes inside one sealed panel, seals it, and receives a link through an address window; a recipient sees the same envelope and pulls the strip to reveal what is inside. Once torn, the whisper shows through the envelope's window and only the strip's gold perforations remain; once gone, the window is empty.

The ground is a tinted blue-grey ramp, not neutral black; text is paper-light; field labels are small, carbon-printed capitals. Ornament is confined to three materials: the security tint (sealed panels only), the tear strip (the signature), and the brand color (the primary action only). Everything else is flat and quiet: headings set in one printed grotesque (Schibsted Grotesk), everything else in the system UI stack with tabular figures, so the secret itself is the loudest thing on screen. The system refuses the centered dark SaaS card with a lone blue button.

Themes (Light, Terminal, High contrast, Dracula) remap the same token roles; they never change the materials. Brand is deployment-configurable (`BRAND_COLORS`); the values recorded here are the shipped teal default.

**Key Characteristics:**
- Blue-grey envelope ground with paper-light text, tinted rather than neutral.
- Guilloché security tint lines sealed envelopes; opened envelopes lose it.
- A gold perforated tear strip is the one signature device, printed on seal and torn on reveal.
- Carbon-printed labels: 11px, semibold, uppercase, 0.08em tracking.
- Brand fill reserved for the primary action; Schibsted Grotesk on h1/h2 only, system UI stack and tabular numerals everywhere else.

## Colors

A tinted blue-grey envelope stock with one gold signature and one deployment-owned action color.

### Primary
- **Deployment Brand** (brand-primary, hover brand-primary-hover): the fill of the primary action button and the brand mark in the nav. Supplied by `BRAND_COLORS`; never hard-code it.
- **Brand Signal** (brand-signal): the focus outline, success and state-mark icons, links inside rendered secret prose. Small and functional only.

### Secondary
- **Seal Gold** (seal-gold, with seal-ink text): the tear strip, the seal tab riding on it, the torn edge left after opening, text selection tint, and the input caret. It means "sealed / opens once".

### Tertiary
- **Security Tint** (security-tint): the guilloché lining, laid at 30% through a wave mask behind sealed envelopes. Never used as a fill, text, or border color.

### Neutral
- **Envelope Ground** (envelope-ground): page background, inset field and window wells.
- **Envelope Panel** (envelope-panel): envelope and nav surfaces; also the color punched through the strip's perforations.
- **Envelope Raised** (envelope-raised): active segment, quiet button, info notice, menus.
- **Envelope Rule / Rule Strong** (envelope-rule, envelope-rule-strong): 1px borders; the stronger rule on hover and on the address window.
- **Carbon 300–500**: secondary text (300), labels and links (400), placeholders and optional hints (500).
- **Paper Light / 100 / 200**: headings (paper-light), field text (100), quiet-button text (200).

### Named Rules
**The One Action Rule.** Brand fill belongs to the primary action, plus the nav brand mark and pressed toggles. Elsewhere brand is only a thin signal (focus ring, a state icon, a prose link), never a panel, band, or background.

**The Gold Means Once Rule.** Seal gold marks the opens-once mechanism and nothing else. If a gold element is not the strip, its tab, its torn edge, the caret, or selection, it is wrong.

**The Ramp Swap Rule.** Themes remap the gray ramp, `--seal`, `--seal-ink`, and `--tint`; components only ever reference roles, so every theme inherits the envelope intact. In Light the ramp inverts (gray-950 becomes white).

## Typography

**Display Font:** Schibsted Grotesk, variable 400–900 (with the system UI stack as fallback), through `--font-display`
**Body Font:** system UI stack (ui-sans-serif, system-ui, sans-serif)
**Label/Mono Font:** ui-monospace stack for links, secret content, and code

**Character:** Plain, printed, official. A firm newspaper grotesque sets the headings like the printed lines on a bank form; the body stays in the reader's own system face, and tabular numerals keep expiry, counts, and codes aligned. Schibsted Grotesk is OFL-licensed and self-hosted (latin + latin-ext variable woff2, `font-display: swap`); no third-party font requests. The Terminal theme maps `--font-display` and the whole stack to mono.

### Hierarchy
- **Display** (Schibsted Grotesk 700, 1.875rem → 2.25rem at sm, -0.015em): the one page heading on create, submit, about, stats.
- **Headline** (Schibsted Grotesk 700, 1.5rem → 1.875rem at sm): headings inside state envelopes (reveal, decrypted, burned, expired, pending).
- **Title** (Schibsted Grotesk 600, 1.25rem): result envelope and section headings ("Request created!", stats sections); dialog titles at 1.125rem.
- **Figure** (Schibsted Grotesk 600–700, 2.25rem, tabular): headline numbers on stats; the first figure takes 700 and paper-light, the rest 600 and paper-200.
- **Body** (400, 1rem, relaxed 1.625): lead copy in carbon-400, max ~42rem (`max-w-2xl`). Headings balance; paragraphs wrap pretty.
- **Body small** (400, 0.875rem): fields, buttons in tight contexts, notices, links.
- **Label** (600, 11px, 0.08em, uppercase, carbon-400): field labels and the terms of printed fact lists (`dt`). Optional hints inside them drop to normal case, regular weight, carbon-500.
- **Seal** (700, 11px, 0.08em, uppercase, seal-ink on gold): the seal tab text.
- **Mono** (0.875rem): secret textarea, code. The printed link sets at 13px, relaxed, breaking anywhere.

### Named Rules
**The Display Is For Headings Rule.** The display face is set on h1 and h2 (and stat figures) through `--font-display` only; body, labels, fields, and buttons never take it, and nothing references the family name directly.

**The Carbon Label Rule.** Small uppercase tracking belongs to field labels, the terms of printed fact lists, and the seal tab. It is never a decorative line above a heading.

## Layout

A single centered column inside a `max-w-5xl` (64rem) shell with 16px / 24px gutters and 32px / 56px vertical page padding. Work happens in one envelope; the create flow stacks heading, lead, then envelope with no side rails. State pages (confirm, burned, expired, pending, forbidden) share one narrower `max-w-xl` (36rem) column with 40px / 64px vertical padding and an envelope or a state mark above a headline. The view page uses `max-w-3xl`.

Envelope padding is 16px on mobile and 28px from `sm` (640px). Inside, groups step at 20px (`space-y-5`); result envelopes at 16px. Forms collapse from two columns to one below `sm`. The tear strip insets 16px / 28px from the envelope edge to sit inside its padding. Below `sm` the nav links fold behind a Menu button into a dropdown panel (the profile avatar stays in the bar), and an address window holding a printed link stacks the link above its copy button. Breakpoints are Tailwind's (sm 640px, md 768px, lg 1024px); `md` splits the stats bar charts into two columns, `lg` puts the four stat figures in one row. The nav carries only the brand mark and name; the page H1 and its one-line promise say what the product is. On the compose page the content block sits 40px below the header from `sm`, the composer opens at 128px and grows with content, and the secret generator rides at the end of the Send/Receive · Text/File row (icon-only below `sm`), so the sliders and the seal line fit a 1280×800 laptop viewport.

## Elevation & Depth

Hybrid and restrained. Envelopes sit on the ground with a hairline inner top highlight plus one deep, soft, negatively spread drop; the rest is tonal (ground → panel → raised). Inset wells (field, window) read as cut into the paper. The strip is the only element that floats above its envelope.

### Shadow Vocabulary
- **Envelope lift** (`box-shadow: 0 1px 0 color-mix(in oklab, var(--color-white) 6%, transparent) inset, 0 18px 40px -24px rgb(0 0 0 / 0.55)`): every envelope.
- **Address window well** (`box-shadow: 0 2px 8px -4px rgb(0 0 0 / 0.6) inset`): the link window.
- **Strip float** (`box-shadow: 0 2px 6px -2px rgb(0 0 0 / 0.4)`): the tear strip band.
- **Action glow** (`box-shadow: 0 6px 16px -8px color-mix(in oklab, var(--color-brand-500) 70%, transparent)`): primary button; on the strip it adds a 4px panel-colored ring that cuts it out of the band.
- **Active segment** (`box-shadow: 0 1px 0 color-mix(in oklab, var(--color-white) 8%, transparent) inset, 0 2px 6px -2px rgb(0 0 0 / 0.5)`).
- **Overlay** (`0 12px 28px -12px rgb(0 0 0 / 0.6)` help tooltips, `0 16px 40px -12px rgb(0 0 0 / 0.6)` menus, `0 24px 60px -20px rgb(0 0 0 / 0.7)` dialogs, with a blurred 80% ground backdrop).
- **Blocked rule** (`box-shadow: inset 0 0 0 1px var(--color-gray-700)`): replaces the action glow on a blocked primary button, so it reads as a flat raised slot rather than a lit action.

### Named Rules
**The Soft Drop Rule.** Shadows are soft, dark, and negatively spread. No hard offsets, no colored glows except the brand action glow.

## Shapes

Softly rounded stationery. Envelopes and the empty state take the largest corner (16px); buttons, segmented controls, windows, notices, and the link pair box 12px; fields, quiet buttons, segment buttons, chip selects, and tooltips 8px; the seal tab 6px; the theme swatch 3px. Small measures (strength meter, stat bars, avatar, help tip) are full pills or circles. Controls stand on two heights: 44px for fields, primary and quiet buttons; 36px for small buttons, segments, and chip selects. Borders are 1px envelope-rule throughout. Dashed rules mean "perforated / not yet filled": the line between the submit and view halves of a link pair, the chart gridlines, the empty-state outline, the file drop zone. The strip breaks the soft language on purpose: a straight band with notched, V-cut ends (5px clip-path inset) and two rows of punched perforations (6px pitch). The torn edge is the envelope's own top edge torn irregularly, with a faint gold perforation row beneath it. Terminal theme flattens every corner to 2px.

## Components

### Buttons
- **Shape:** gently rounded (12px).
- **Height:** one control height, 44px minimum, shared with fields and quiet buttons. The small size (`.psst-btn-sm`) is 36px, 0.875rem, 20px horizontal padding, for copy buttons beside a window and inline saves; it replaces ad-hoc padding overrides.
- **Primary:** brand fill, on-accent text, semibold, 24px horizontal padding, icon gap 8px, with the action glow.
- **Hover / Press / Focus:** hover lifts to the lighter brand step (brand-500); press drops the button 1px; focus-visible shows a 2px brand-signal ring offset 2px against the ground.
- **Blocked** (disabled and not busy, e.g. a weak password): raised-panel fill, carbon-400 text, the blocked inset rule in place of the glow, not-allowed cursor, no hover or press. It reads as unavailable, never as a faded brand button.
- **Busy** (`aria-busy="true"` while encrypting, creating, or loading): keeps the brand fill and its label, hides the leading icon, and shows a 16px currentColor ring spinner in its place with a progress cursor. Under reduced motion the ring stays as a static mark.
- **Quiet:** raised panel fill, 1px rule, 0.875rem medium, 14px horizontal padding, 44px minimum (36px when small), 8px corners; hover brightens fill, border, and text; press drops 1px; disabled at 50% opacity. Pressed toggles may take the brand fill.
- **Link:** carbon-400, underlined in rule-strong with 3px offset; hover turns paper-light and underline current.

### Cards / Containers (Envelope)
- **Corner Style:** 16px.
- **Background:** envelope-panel over a guilloché security-tint lining (sealed only). Like security printing, the lining runs full strength in the margins (16px / 28px, matching the padding) and ramps down to 18% over the next 1.5 margins behind the content, so labels and readouts sit on quiet stock. The wave mask is intersected with a frame built from two added edge ramps (`mask-composite: intersect, add`).
- **Shadow Strategy:** envelope lift.
- **Border:** 1px envelope-rule.
- **Internal Padding:** 16px / 28px.
- **Opened state:** a revealed whisper keeps its lined envelope with only the strip's gold perforations left; a gone one (burned, expired) is an unlined envelope with an empty window.

### Inputs / Fields
- **Style:** inset ground well, 44px minimum height, 1px rule, 8px corners, 10px 12px, 0.875rem paper-100 text, carbon-500 placeholder, gold caret. Selects carry an inline chevron. Hover strengthens the rule.
- **Focus:** border turns brand with a 2px brand ring at 30%.
- **Labels:** carbon-printed label above every field.
- **Help tip:** where a label needs explaining, a 20px round "?" button sits beside the label, outside it: rule-strong border, 11px semibold carbon-400 text, help cursor; hover strengthens border and text; open (`aria-expanded`) turns the border brand-500 and the text paper-light. Its tooltip (`role="tooltip"`, wired by `aria-describedby`) opens on hover, focus, and tap and closes on Escape or blur: a raised panel above the button with a rule-strong border, 8px corners, 256px wide (capped to the viewport), 0.75rem relaxed paper-200 text, and the tooltip overlay shadow. Near a right edge it aligns to the button's end on phones.
- **Chip select:** a compact select for page-level preferences (the nav language picker and theme selector): 36px on the ground well, 1px rule, 8px corners, 0.75rem medium paper-200 text, a 16px carbon adornment inset 10px at the left, and the chevron at the right. Hover and focus follow the field.
- **Theme swatch:** the theme selector's adornment is a 20×14px mini mailer drawn from the active theme's own roles (raised-panel body, a seal band from 58% to 78% of its height, a brand-500 dot, a 1px rule-strong inset edge, 3px corners), so it always previews the theme it sits in. Switching themes cross-fades through a View Transition where supported and is instant under `prefers-reduced-motion`.
- **Stepped slider (`.psst-range`):** the create page's expiry and destroy-after choices. A 44px row holding a 6px ground-well track (rule-strong inset edge, well shadow) filled in carbon-400 up to the thumb, never brand; a 20px paper-100 thumb with a 2px panel ring, a carbon-500 hairline, and the strip-float shadow, which grows 10% on hover (instant under reduced motion) and takes a 3px brand-signal ring on focus-visible. A 2×6px notch sits under each stop, rule-strong ahead of the thumb and carbon-400 at or behind it. The label row puts the carbon label left and the current value right in 0.875rem medium paper-100, mirrored into `aria-valuetext`. Destroy-after's value is a compact 32px number field (56px wide, ground well with well shadow, rule-strong border, centered semibold count, text cursor, field focus ring) so it reads as editable at rest and any exact count fits between stops; its last stop is unlimited. The two sliders share a full-width row.
- **Advanced summary (`.psst-adv-chip`):** while Advanced Options is closed, its summary line is followed by one chip per setting stating the current value: password, network, sign-in (send: viewers; receive: senders, and on when forced), approved readers (receive only), and email notification. Chips are 32px, 6px corners, 0.75rem carbon-400 text with a 14px carbon-500 icon, borderless until hover (rule border, ground wash, paper-light text). A setting changed from its default reads as filled in: rule-strong border, ground-well fill, paper-100 text. Never brand. Clicking a chip opens the section and focuses that setting; the chips hide while it is open and wrap below the summary on phones.

### Password strength
Each rule is a list item whose `data-state` (neutral / ok / fail) shows one inline icon: a minus in carbon, a check, or an x-mark. Beside it a five-segment meter (4px pills, 4px gap, rule-colored at rest) fills one segment per rule met: red below three, amber at three or four, green when all pass.

### Rich editor toolbar
Toolbar buttons are 6px-cornered carbon icons that go raised on hover and take a deep-brand tint with brand-300 icon when pressed. Bold, italic, code, link, bullet, and numbered list are always visible; an ellipsis "More formatting" toggle reveals the rest, and shows a 6px brand-signal dot in its corner while a hidden format is active at the cursor. The "Plain text" switch keeps its icon and hides its label below `sm`.

### Segmented control
Ground well with 4px padding and 12px corners; segments are 36px minimum, 8px corners, carbon-400, medium 0.875rem, 10px horizontal padding (14px from `sm`). Hover adds a raised-panel wash at 60% and paper-light text; press drops 1px; focus-visible takes the 2px brand-signal ring. The active segment (`aria-pressed` / `aria-selected`) is raised panel, paper-light, with the active-segment shadow. In High contrast it takes the brand fill and transitions are off.

### Notices
12px corners, 1px border, 12px 16px, 0.875rem, leading icon. Info is raised panel; warn is amber; error is red, both as translucent tints with a matching border.

### Navigation
Panel-colored bar with a bottom rule, brand-filled 32px lock mark plus bold brand name; a language chip select (language icon adornment) leads the links, which are 0.875rem medium carbon-400 pills (8px corners) that go raised + paper-light on hover and `aria-current`. Below `sm` the chip and links collapse behind a quiet "Menu" button into a 240px raised dropdown panel (12px corners, menu overlay shadow, `data-open`, Escape and outside click close it); inside it the language chip stretches to the panel width. The round profile avatar stays in the bar. The theme chip follows the language chip: from `sm` it is compact, the swatch and chevron only (60px; the theme name is its accessible label and tooltip); in the phone menu it stretches to the panel width under a small "Theme" label. The sign-in page, which has no nav bar, carries the same compact chip in its top-right corner. The footer holds only the tagline and the GitHub link.

### Tear Strip (signature)
A 14px gold band across the envelope, perforated top and bottom with notched ends. It carries a seal tab ("1 view (burn)") and, on the compose and reveal screens, the primary button riding on it. The band's clip-path is driven by one custom property, `--psst-tear` (0% → 100%), which pulls the band off from the left.

**Seal line.** Before a whisper is sealed, the compose envelope closes with an unprinted strip (`.psst-strip-unsealed`, `data-seal`): the same 14px band punched in rule-strong holes over a 45% rule wash, carrying the live policy tab on the left and Encrypt & Share / Create Request on the right. Sealing is the act of creating: once the request succeeds, `PsstMotion.seal()` sets `data-sealing` and tweens `--psst-print` (0% → 100%, 0.45s `power2.inOut`, notched leading edge) to print gold along the line, then the composer gives way to the result envelope, whose strip is already printed (`data-sealed` skips the reprint).

Motion (GSAP, `expo.out`): pages settle once (14px rise + fade, 0.7s, 60ms stagger); a result envelope opens (18px rise, blur 4px → 0, 0.6s) and, unless it was just sealed on the page, prints its strip left to right (clip-path, 0.9s `power2.inOut`); reveal tears the band itself by tweening `--psst-tear` to 100% (0.45s `power3.in`) while the flap lifts 8px and fades to 50%. `tear()` returns a Promise, and the confirm form submits only once the tear completes (900ms safety timeout). While a request waits, the strip draws itself over 5s on a loop matched to the 5s page reload. Under `prefers-reduced-motion` all of it is instant and the waiting draw is off.

### Torn Edge
The faint row of gold perforation holes (`.psst-torn-edge`, 3px, 6px pitch, 70% opacity) left along the bottom of the reveal envelope where its strip came off. There is no torn-paper edge: the envelope itself stays whole.

### Empty Window
Burned and expired whispers show the same envelope with nothing inside: unlined (`.psst-envelope-open`), heading and one explanatory sentence, then an empty window (`.psst-empty-window`: 96px minimum, 12px corners, 1px dashed rule-strong outline, ground at 50%, a 28px carbon-500 mark — fire for burned, clock for expired), then the primary action.

### Sealed Window
On the reveal confirmation, the window where the whisper will appear: an address-window well (rule-strong border, 12px corners, well shadow, 96px minimum) filled with a dense two-way 45° security hatch in the tint at 20% (1px lines, 6px pitch), so nothing shows through. A ground-colored label in its center carries a lock and the local-decryption promise. Above it the heading speaks to the recipient in plain words ("A whisper is waiting for you"; "Your requested whisper has arrived" for receive requests) and one sentence states the view policy and what to do before leaving; the printed facts and the tear strip with Reveal follow.

The revealed whisper opens in that same window rather than on a separate torn panel: the reveal page is the confirmation envelope again (same width, still lined), with the strip torn off, so only its faint gold perforations (`.psst-torn-edge`) remain along the bottom where the band was. The heading names the window's state (Decrypted Whisper / File / Files, Password Required, Decryption Failed). Before content arrives the window keeps its hatch and carries a ground-colored panel (`.psst-window-panel`, 448px max, 8px corners) for the password prompt or the error, or a note-style pill with a spinner while decrypting. When text or files arrive, `data-open` lifts the hatch (0.5s fade, instant under reduced motion) and the window becomes the reading surface: a header row with the view count and Copy, then the text; or the file list (rows on the raised panel tone) and Download all. Content rises into it with the result-open motion. Between the confirmation and the reveal page the browser morphs the envelope, heading, and window (cross-document View Transitions, opted into by those two pages only through `reveal_transition.html`, 0.45s `expo.out`, off under reduced motion; unsupported browsers just load the page). On those pages the tear leaves the flap still so the morph starts from rest. A burn notice in amber appears under the heading only once the content is shown.

### Address Window
The link shows through a ground-colored inset window with a rule-strong border, 12px corners, and a compact copy button inside. The link is printed in full (13px mono, breaking anywhere, select-all) with its key fragment dimmed to carbon-500; a screen-reader-only input keeps the value. Copy buttons swap to a check icon and "Copied!" for 2s. Below `sm` the window stacks the link above its button.

### Link Pair (receive result)
Submit and view links share one 12px bordered box split by a dashed perforation. The submit half (paper-airplane icon, "share this") copies with the primary button; the view half sits sunk on ground at 60% with a key icon and a quiet copy button ("keep this").

### Printed Facts
A short `dl` above the confirm strip, under a hairline rule: Expires in, Views ("N of M left"), Password Required, each a carbon label term over a value. Two columns, three from `sm`.

### Stats
Headline numbers sit inside a sealed envelope as Figure type under carbon labels. The trend chart lives in an opened envelope: brand bars at 80% (brand-400 on hover) with 3px top corners, dashed gridlines, peak/0 axis labels, and raised hover tooltips. Weekday and expiry bars are 6px full pills on a raised track; weekday in brand, expiry in carbon-400.

### Empty State
A dashed, 16px-cornered box with an unaddressed envelope drawn in carbon line work centered above carbon-400 body-small text. Used for no receives, no API tokens (with a "Run psst login" hint), and an empty stats trend.

### Pending
The waiting envelope: an envelope state mark, a headline, a "Last checked" local time in carbon xs, and a waiting strip that draws itself between reloads.

## Do's and Don'ts

### Do:
- **Do** reference role tokens (gray ramp, `--seal`, `--seal-ink`, `--tint`, `--brand-*`) so every theme and deployment brand carries over.
- **Do** keep the security tint on sealed envelopes only and remove it once an envelope is opened.
- **Do** put the tear strip on the envelope that opens once, and show the seal tab when it burns.
- **Do** label every field with the carbon-printed label (11px, 600, uppercase, 0.08em).
- **Do** make every new motion instant under `prefers-reduced-motion`, and keep content visible when GSAP is absent.
- **Do** set h1/h2 through `--font-display` so the Terminal theme can swap it to mono.
- **Do** use the empty-state envelope for any list or chart with nothing in it.

### Don't:
- **Don't** fill panels, bands, or backgrounds with brand; one brand-filled primary action per view.
- **Don't** use seal gold for status, emphasis, or decoration outside the strip, its tab, and its torn edge.
- **Don't** use neutral black or untinted grays for the default ground; the stock is blue-grey (only the High contrast and Terminal themes go to true black).
- **Don't** set small uppercase tracked text above headings as an eyebrow.
- **Don't** use hard offset shadows or colored glows beyond the brand action glow.
- **Don't** set body copy, labels, fields, or buttons in the display face.
