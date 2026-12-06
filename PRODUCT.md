# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

IT/ops staff, developers, and helpdesk at organizations that self-host psst-secret. They hand
credentials to colleagues or customers in the middle of another task. Recipients are often
non-technical and arrive cold from a one-time link in an email or chat message.

## Product Purpose

psst-secret shares secrets, called **whispers**, without the server ever seeing plaintext or keys.
Senders encrypt text or files in the browser and share a link; receivers request a whisper with a
submit link and get it encrypted to their own key. Success is a secret delivered once, to the right
person, and then gone.

## Positioning

Truly zero-knowledge: AES-256-GCM in the browser with the key in the URL fragment, a post-quantum
hybrid (ML-KEM-768 + X25519) receive mode, ciphertext kept only in Redis memory, self-hostable,
white-labelable, and open source.

## Operating Context

- Send mode: compose text/files, set password, burn-after-reading/max views, expiry, IP/CIDR and
  sign-in restrictions, then copy a link.
- Receive mode: create a submit link, share it, wait for the submission, reveal it.
- Recipients confirm before revealing; burned, expired, forbidden, and pending states are common.
- Optional: SSO/local login, API tokens with a CLI loopback flow, anonymous statistics, saved
  receive requests in the browser, email notifications.

## Capabilities and Constraints

- Django templates + Tailwind v4 + Alpine.js; GSAP is the animation library. No CDNs or runtime
  network assets; fonts must be self-hosted or system fonts.
- UI colors go through the gray/brand token layer so the optional themes (Dark default, Light,
  Terminal, High contrast, Dracula) and deployment brand colors keep working.
- Five languages (en, da, cs, sv, fil); layouts must tolerate longer strings.

## Brand Commitments

- Name `psst-secret`; secrets are "whispers" in user-facing text. Tagline in footer:
  "Psst! Don't tell anyone."
- White-labeling of name, logo, favicon, and brand colors must keep working.
- Existing copy and translations stay unchanged during visual work.

## Evidence on Hand

- Wordmarks: `docs/images/psst-secret-wordmark-dark.svg`, `docs/images/psst-secret-wordmark-light.svg`.
- No testimonials, customer logos, or benchmarks exist; do not fabricate them.

## Product Principles

1. Trust is shown, not claimed: make where encryption happens visible and accurate.
2. The recipient is a stranger in a hurry; their path must be obvious and calm.
3. Sender options stay available without crowding the one thing they came to do.
4. Every deployment is someone else's brand; the design must survive their logo and colors.
