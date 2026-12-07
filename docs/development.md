# Development

## Requirements

- Python 3.14 and [uv](https://docs.astral.sh/uv/)
- [prek](https://prek.j178.dev/) for the Git hooks, installed as a uv tool rather than into the project venv
- Node.js 20+ and npm (frontend builds)
- Redis 7+ with persistence disabled
- PostgreSQL 16+, or SQLite for development

## Local setup

```bash
git clone https://github.com/ch0wm3in/psst-secret.git && cd psst-secret
uv sync
uv tool install prek
prek install
source .venv/bin/activate
# Create .env (at least DEBUG=True and a SECRET_KEY) and load it into your shell
python manage.py tailwind install
python manage.py tailwind build
docker compose up -d redis
python manage.py migrate
python manage.py runserver
```

Open <http://localhost:8000>. See [configuration.md](configuration.md) for all settings.

## Frontend assets

Tailwind, Alpine.js, GSAP, noble-post-quantum, Tiptap, Heroicons, the Schibsted Grotesk
heading font (copied to `theme/static/fonts/`), and esbuild are locked in `theme/static_src/`. The build copies GSAP to `theme/static/js/gsap.min.js`, and
`base.html` loads it on every page with `static/js/motion.js`, which plays the
envelope motion (settle on load, print and tear the seal strip) and skips it under
`prefers-reduced-motion`. The build also minifies `static/js/` into `theme/static/js/`. Edit
the source files, never the generated assets. Nothing is loaded from a CDN at runtime.

`static/js/crypto.js` holds the page logic and imports the format from the
[`@psst-secret/crypto`](#crypto-package) package in `packages/crypto/`. esbuild bundles
both, including noble-post-quantum, into `crypto.min.js`. Templates call package
functions through `window.PsstCrypto`.

The UI theme palettes live in `theme/static_src/src/themes.css`, and the shared
components (`psst-envelope`, `psst-strip`, `psst-seg`, `psst-field`, `psst-btn`, …) in
`theme/static_src/src/styles.css`; see [DESIGN.md](../DESIGN.md). Keep new components
on the shared color utilities so they follow the active palette. Use `text-on-accent`
for text on solid `bg-brand-600` controls and `text-white` for headings and strong
text on neutral surfaces. The theme preference script runs before the stylesheet
so saved themes take effect before the page is painted.

| Command | Use |
|---|---|
| `python manage.py tailwind start` | Watch CSS while editing templates (builds JavaScript once at startup) |
| `npm --prefix theme/static_src run build:custom` | Rebuild after editing a script in `static/js/` or `packages/crypto/` |
| `npm --prefix theme/static_src run build:icons` | Rebuild the icon sprite after adding an icon |
| `python manage.py tailwind build` | Rebuild all frontend assets (run before `collectstatic`) |

### Icons

Icons come from [Heroicons](https://heroicons.com). Use the `{% icon %}` tag from
`whispers_extras`:

```django
{% icon "lock-closed" class="w-5 h-5" %}        {# 24px outline (default) #}
{% icon "solid/lock-closed" class="w-5 h-5" %}  {# 24px solid #}
{% icon "mini/x-mark" class="w-4 h-4" %}        {# 20px solid #}
{% icon "micro/x-mark" class="w-3 h-3" %}       {# 16px solid #}
```

The build only includes icons it finds in `{% icon %}` tags under `templates/`, plus
style-prefixed names such as `"outline/lock-closed"` in `whispers/` Python files. It
writes them to `theme/static/icons/heroicons.svg` and fails on unknown names.

### Secret generator

Passwords and passphrases are generated in the browser with `crypto.getRandomValues`
and unbiased rejection sampling, using the [EFF large wordlist](https://www.eff.org/dice)
for passphrases. Other scripts can call
`window.PsstSecretGenerator.generate('password' | 'passphrase' | 'whisperPassword', overrides)`.

## Project structure

```
psst_secret/             Django project settings and URLs
theme/static_src/        Locked frontend build dependencies
theme/static/            Generated CSS, JavaScript, and icons (do not edit)
whispers/                Main app
├── models.py            Whisper metadata (no ciphertext)
├── redis_store.py       Ciphertext storage and atomic reveal/submit transitions
├── views.py             Pages and JSON API
├── serializers.py       API serializers
├── stats.py             Opt-in anonymous hourly counters
├── email.py             Email notifications
├── middleware.py        No-cache and login-required middleware
├── apps.py              Background cleanup thread
├── management/          Management commands (e.g. cleanup_expired)
├── templatetags/        Template tags (icon, settings_value, to_json, …)
└── tests/               Django and Playwright tests
static/js/               Client-side page logic, secret generator, and helpers
packages/crypto/         @psst-secret/crypto, the encryption format as an npm package
spec/                    OpenAPI schema and encryption format test vectors
templates/               Django templates (Tailwind CSS)
locale/                  Danish, Czech, Swedish, and Filipino translations
docs/                    Documentation
```

## Translations

The UI ships in English, Danish (`da`), Czech (`cs`), Swedish (`sv`), and Filipino
(`fil`). Catalogs live in `locale/<lang>/LC_MESSAGES/`:

| Catalog | Covers | Mark strings with |
|---|---|---|
| `django.po` | Templates (including inline scripts) and Python | `{% trans %}`, `{% blocktrans %}`, `gettext()` |
| `djangojs.po` | Files in `static/js/` | `gettext()`, `interpolate()` |

The JavaScript catalog is served at `/jsi18n/` and loaded before other scripts. Never
build sentences by concatenation, because word order differs between languages:

```js
interpolate(gettext('This whisper will be destroyed after %s views.'), [maxViews]); // good
'This whisper will be destroyed after ' + maxViews + ' views.';                     // bad
```

After changing user-facing strings:

```bash
python manage.py makemessages -l da -l cs -l sv -l fil --ignore='node_modules' --ignore='theme/static_src/*' --ignore='staticfiles/*' --ignore='.venv/*'
python manage.py makemessages -l da -l cs -l sv -l fil -d djangojs --ignore='node_modules' --ignore='theme/*' --ignore='staticfiles/*' --ignore='.venv/*'
# Fill in empty msgstr entries and review any marked #, fuzzy
python scripts/check_translations.py
python manage.py compilemessages -l da -l cs -l sv -l fil
```

The Docker entrypoint compiles messages on startup. To add a language, add it to
`LANGUAGES` in `psst_secret/settings.py` and repeat the commands with `-l <code>`.

## Testing

```bash
pytest -n 4                                  # Django tests (browser tests skipped)
pytest --browser-smoke -n 4                  # Django and browser smoke tests
pytest --browser-tests -n 4                  # Django and all browser tests
```

Adjust `-n` to your machine, or use `-n 0` to run sequentially. Before committing, run
`prek run --all-files` from the activated venv, since some hooks run `python manage.py`.

### Secret scanning

See [Betterleaks installation](https://github.com/betterleaks/betterleaks)

```bash
betterleaks -c betterleaks.toml .
```

[`betterleaks.toml`](../betterleaks.toml) extends the default rules with `psst-secret-api-token`, which detects
`psst_` API tokens; `betterleaks config check betterleaks.toml` runs its rule tests. Known false positives, such as
the test vectors and fixture passwords, are listed by fingerprint in [`.betterleaksignore`](../.betterleaksignore),
which betterleaks loads from the scanned directory. Add one with
`printf '%s' '<value>' | betterleaks fingerprint`, or put `betterleaks:allow` in a comment on the line. The
`betterleaks` prek hook scans staged changes with the same config and ignore file.

### Browser tests

The Playwright tests in `whispers/tests/browser/` run the real client-side encryption
against an isolated live server, with a fresh fake Redis and test database per test.
No running app or Redis is needed, and they must never target a deployed instance. Set
`DATABASE_URL=sqlite:///:memory:` to run without PostgreSQL.

Browser tests are split into two groups:

- **Smoke tests** (`@pytest.mark.smoke`, enabled with `--browser-smoke`): fast core
  end-to-end flows and client-side security checks run on every pull request in CI.
- **Complementary tests** (all other browser tests, enabled with `--browser-complementary`
  or included in `--browser-tests`): extended compatibility, translation, error-recovery,
  and multi-tab edge cases run locally by developers.

```bash
playwright install chromium webkit   # once; on Linux also: playwright install-deps
npm ci --prefix theme/static_src
python manage.py tailwind build              # after changing JavaScript or templates
pytest whispers/tests/browser --browser-smoke -n 4 --browser chromium --browser webkit
pytest whispers/tests/browser --browser-complementary -n 4 --browser chromium --browser webkit
pytest whispers/tests/browser --browser-tests -n 4 --browser chromium --browser webkit # Firefox is left out on purpose, since it's too unstable to run atm.
```

- Debug with `-n 0 --headed` or `-k <test_name>`.
- Add `--tracing=retain-on-failure --screenshot=only-on-failure` to keep artifacts, and
  open traces with `playwright show-trace <trace.zip>`. Artifacts in `test-results/`
  contain test keys and passwords, so treat them as sensitive.
- Browser tests do not cover real SSO providers, email delivery, or production proxy
  setups.

CI runs the Django tests, the `@psst-secret/crypto` package tests, and the Chromium and
WebKit browser smoke tests as separate parallel jobs on every pull request.

## Format specification and API schema

The [encryption format](format.md) and the `/api/v1/` endpoints are a contract with
third-party clients, so follow the [compatibility policy](format.md#compatibility-policy)
when changing them.

- **OpenAPI schema.** After changing API views or serializers, regenerate
  `spec/openapi.yaml`. The Django tests fail when it is out of date.
- **Test vectors.** `spec/vectors/v1/` is generated from fixed inputs. Regenerate it
  only when adding cases; existing outputs must not change within a format version.
  `packages/crypto` tests the package against them in Node.js, and
  `whispers/tests/browser/test_format.py` tests the bundled web UI.

```bash
python manage.py spectacular --file spec/openapi.yaml
node spec/vectors/generate.mjs               # needs npm ci --prefix theme/static_src
```

### Crypto package

`packages/crypto/` is published to npm as `@psst-secret/crypto`. It must stay free of
DOM and UI code; translated messages and page logic belong in `static/js/crypto.js`.
`theme/static_src` links it with a `file:` dependency, so edits are picked up by the
next frontend build. Its dependencies resolve from `theme/static_src/node_modules`, so
pin `@noble/post-quantum` to the same version in both `package.json` files; the build
fails if they differ.

```bash
npm ci --prefix packages/crypto
npm test --prefix packages/crypto            # format vectors and unit tests
```

The major version is the format version, so a format version 2 is released as `2.0.0`.
The release tag sets the version; `version` in `packages/crypto/package.json` stays at
the `1.0.0-dev` placeholder and is never bumped. To release, push a tag named
`npm-crypto-v<version>`, such as `npm-crypto-v1.0.1`, on `main`. The
[publish workflow](../.github/workflows/npm-crypto.yml) stamps that version into
`package.json`, runs the tests, which fail if the major version does not match the
format version, and publishes through npm
[trusted publishing](https://docs.npmjs.com/trusted-publishers), so no npm token is
stored in GitHub. The `v*` tags remain for Docker releases.

npm only accepts a trusted publisher for a package that already exists, so the first
version is published by hand from a maintainer account in the `psst-secret` npm org:

```bash
cd packages/crypto
cp ../../LICENSE .
npm version 1.0.0 --no-git-tag-version
npm publish --access public
rm LICENSE && git checkout package.json package-lock.json
```

Then, on npmjs.com, open the package's **Settings → Trusted publishing**, choose GitHub
Actions with owner `ch0wm3in`, repository `psst-secret`, and workflow `npm-crypto.yml`,
and allow `npm publish`. Afterwards, set **Publishing access** to require two-factor
authentication and disallow tokens.
