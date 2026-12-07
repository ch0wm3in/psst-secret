---
version: 1
slug: "templates-whispers-create-html"
primary_target: "templates/whispers/create.html"
related_targets: ["templates/whispers/view.html","templates/whispers/submit.html","templates/base/layout.html"]
---

# Surface: psst-secret app (create, reveal, submit, status pages, shell)

Mode: Operate. Audience: IT/ops/helpdesk senders mid-task; non-technical recipients arriving cold from a link.
Job: sender reaches a copied link in seconds; recipient knows instantly what they will reveal and that it disappears.
Constraints: keep behavior, JS element IDs, copy and translations; white-label brand colors/logo/name; no CDNs or web fonts; themes keep working through tokens. Must not read as hacker/terminal, neon, crypto, or generic SaaS; motion never slows the task.

## Direction contract

THESIS: A whisper is a bank PIN mailer: sealed in a security-tinted envelope, opened once by pulling a tear strip. Refuses the centered dark SaaS card with a blue button.

OWN-WORLD: Blue-grey envelope ground (tinted gray ramp), paper-light text, a fine two-direction security-tint lining (guilloché-like hatch) on sealed panels only, a gold perforated tear strip as the seal signature, carbon-printed field labels (small uppercase), brand color reserved for the primary action. System UI stack, tabular figures.

STORY: The visitor sees the whole job in one sealed panel, understands encryption happens here in the browser, writes or generates the secret, picks expiry and burn, seals it, and copies a link from an envelope whose strip shows it opens once. The recipient sees a sealed envelope and pulls the strip to reveal.

FIRST VIEWPORT: Tinted header bar (brand mark left, language/About/Stats right). Left-aligned 1120px column: H1 and one-line promise; then the envelope panel holding Send/Receive and Text/File segmented controls in one row, the content field, then a four-cell options row (Expires, Destroy, Advanced, primary Encrypt & Share right-aligned); a gold perforated strip closes the panel.

FORM: The PIN Mailer, position 1 on my ordered list (IMPECCABLE'S PICK), seed:cd69b3156c49e73b. Signature move: the tear strip. Motion grammar (GSAP): panel settles in once on load; sealing collapses the composer into the result envelope; reveal tears the strip left to right and lifts the flap; all instant under prefers-reduced-motion.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
