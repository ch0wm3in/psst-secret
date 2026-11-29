import base64
import email
import email.policy
import json
import re
import uuid
from urllib.parse import urlsplit

import pytest
from django.utils import translation
from django.utils.translation.trans_real import DjangoTranslation
from playwright.sync_api import expect

from whispers.models import HourlyWhisperStats
from whispers.tests.browser.test_flows import _reveal, _submit

pytestmark = pytest.mark.browser


def _contrast_ratio(colors):
    def luminance(rgb):
        channels = [int(value) / 255 for value in re.findall(r"\d+", rgb)]
        return sum(
            weight * (x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4)
            for weight, x in zip((0.2126, 0.7152, 0.0722), channels, strict=True)
        )

    low, high = sorted(map(luminance, colors))
    return (high + 0.05) / (low + 0.05)


@pytest.mark.browser_settings(
    PSST_ENABLE_STATS=True, PSST_ENABLE_RICH_TEXT=True, PSST_ENABLE_THEMES=True
)
def test_selectable_themes(page, app_url):
    page.goto(app_url)
    html = page.locator("html")
    selector = page.get_by_role("combobox", name="Theme")
    expect(selector).to_have_value("dark")
    expect(html).to_have_attribute("data-theme", "dark")

    body = page.locator("body")
    colors = "el => [getComputedStyle(el).color, getComputedStyle(el).backgroundColor]"
    palettes = {tuple(body.evaluate(colors))}
    for theme in ("light", "terminal", "high-contrast", "dracula"):
        selector.select_option(theme)
        expect(html).to_have_attribute("data-theme", theme)
        palettes.add(tuple(body.evaluate(colors)))
        expect(page.locator(".psst-editor")).to_be_visible()
        page.locator("#generate-secret-options-btn").click()
        expect(page.locator("#secret-generator")).to_be_visible()
        page.keyboard.press("Escape")
    assert len(palettes) == 5

    page.add_init_script("""new MutationObserver(records => {
            if (records.some(record => record.target === document.documentElement)
                && document.documentElement.dataset.theme === 'dracula') {
                window.themeAppliedBeforeBody = document.body === null;
            }
        }).observe(document, { subtree: true, attributeFilter: ['data-theme'] });""")
    page.get_by_role("link", name="Statistics", exact=True).click()
    expect(page.locator("#trend-heading")).to_be_visible()
    expect(selector).to_have_value("dracula")
    assert page.evaluate("window.themeAppliedBeforeBody") is True
    page.reload()
    expect(selector).to_have_value("dracula")
    assert page.evaluate("window.themeAppliedBeforeBody") is True

    page.goto(app_url)
    selector.select_option("high-contrast")
    for element in (body, selector, page.locator("#tab-text")):
        assert _contrast_ratio(element.evaluate(colors)) >= 7
    page.keyboard.press("Tab")
    expect(page.locator(":focus-visible")).to_have_css("outline-width", "3px")


@pytest.mark.browser_settings(
    ENABLE_AUTH=True, ENABLE_LOCAL_LOGIN=True, PSST_ENABLE_THEMES=True
)
def test_theme_on_sign_in_and_invalid_preference(page, app_url):
    page.goto(app_url + "/login/")
    page.evaluate("localStorage.setItem('psst-theme', 'invalid')")
    page.reload()
    selector = page.get_by_role("combobox", name="Theme")
    expect(selector).to_have_value("dark")
    selector.select_option("light")
    page.goto(app_url)
    expect(selector).to_have_value("light")
    expect(page.locator("body")).to_have_css("background-color", "rgb(255, 255, 255)")


@pytest.mark.browser_settings(
    PSST_ENABLE_THEMES=False, ENABLE_AUTH=True, ENABLE_LOCAL_LOGIN=True
)
def test_themes_can_be_disabled(page, app_url):
    page.goto(app_url)
    page.evaluate("localStorage.setItem('psst-theme', 'light')")

    for path in ("/", "/login/"):
        page.goto(app_url + path)
        expect(page.get_by_role("combobox", name="Theme")).to_have_count(0)
        expect(page.locator("html")).to_have_attribute("data-theme", "dark")
        expect(page.locator('script[src$="/theme-preference.min.js"]')).to_have_count(0)

    assert page.evaluate("localStorage.getItem('psst-theme')") == "light"


@pytest.mark.browser_settings(PSST_ENABLE_THEMES=True, PSST_ENABLE_RECEIVE_HISTORY=True)
def test_selected_controls_keep_accent_text_on_hover(page, app_url, create_whisper):
    submit_url, _ = create_whisper(kind="receive")
    page.get_by_role("combobox", name="Theme").select_option("high-contrast")

    def select_and_check(active, inactive):
        page.locator(active).click()
        expect(page.locator(active)).to_have_css("color", "rgb(0, 0, 0)")
        page.locator(inactive).hover()
        expect(page.locator(inactive)).to_have_css("color", "rgb(255, 255, 255)")

    page.goto(app_url)
    select_and_check("#tab-file", "#tab-text")
    select_and_check("#tab-text", "#tab-file")
    select_and_check("#tab-receive", "#tab-send")
    select_and_check("#tab-send", "#tab-receive")
    page.locator("#generate-secret-options-btn").click()
    select_and_check("#sg-tab-passphrase", "#sg-tab-password")

    page.goto(submit_url)
    select_and_check("#tab-file", "#tab-text")

    page.goto(app_url + "/receives")
    select_and_check('[data-receive-filter="pending"]', '[data-receive-filter="all"]')


def test_navigation_optional_features_and_not_found(page, app_url):
    response = page.goto(app_url)
    assert "no-store" in response.headers["cache-control"]
    expect(page.locator("#creator-only")).to_have_count(0)
    expect(page.locator("#notify-email")).to_have_count(0)
    expect(page.get_by_role("link", name="Statistics", exact=True)).to_have_count(0)
    page.get_by_role("link", name="About", exact=True).click()
    expect(page).to_have_url(app_url + "/about")
    expect(page.locator("main")).to_contain_text("psst-secret")
    assert page.goto(app_url + "/stats").status == 404
    assert page.goto(app_url + "/does-not-exist").status == 404
    assert page.goto(app_url + f"/whisper/{uuid.uuid4()}").status == 404
    expect(page.locator("h1")).to_contain_text("burned")
    assert page.goto(app_url + f"/submit/{uuid.uuid4()}").status == 404


_LOGO = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIzMiIgaGVpZ2h0PSIzMiIvPg=="


def test_heroicons_sprite_renders(page, app_url):
    sprite = page.request.get(app_url + "/static/icons/heroicons.svg")
    assert sprite.ok
    assert 'id="outline-adjustments-horizontal"' in sprite.text()
    page.goto(app_url)
    icon = page.locator("#generate-secret-options-btn svg")
    expect(icon).to_be_visible()
    box = icon.bounding_box()
    assert box["width"] > 0 and box["height"] > 0


@pytest.mark.browser_settings(BRAND_COLORS={})
def test_default_branding_and_footer(page, app_url):
    page.goto(app_url)
    expect(page).to_have_title("psst-secret — New Whisper")
    expect(page.locator("nav")).to_contain_text("psst-secret")
    expect(page.locator('nav use[href$="#outline-lock-closed"]')).to_have_count(1)
    expect(page.locator("[data-brand-logo]")).to_have_count(0)
    expect(page.locator("nav [data-nav-brand-name]")).not_to_have_class("sr-only")
    expect(page.locator('link[rel="icon"]')).to_have_attribute(
        "href", re.compile(r"^data:image/svg\+xml,.*%232dd4bf")
    )
    footer = page.locator("footer")
    expect(footer).to_contain_text("psst-secret — Psst! Don't tell anyone.")
    expect(footer.get_by_role("link", name="GitHub repository")).to_be_visible()


@pytest.mark.browser_settings(
    PSST_BRAND_NAME="Acme Vault",
    PSST_BRAND_LOGO_URL=_LOGO,
    PSST_BRAND_FAVICON_URL=_LOGO,
    PSST_HIDE_SOCIAL_LINKS=True,
    PSST_HIDE_FOOTER_TEXT=True,
    APP_VERSION="v9.9.9",
)
def test_white_label_branding(page, app_url, create_whisper):
    page.goto(app_url)
    expect(page).to_have_title("Acme Vault — New Whisper")
    nav = page.locator("nav")
    expect(nav).to_contain_text("Acme Vault")
    expect(nav).not_to_contain_text("psst-secret")
    expect(nav.locator('use[href$="#outline-lock-closed"]')).to_have_count(0)
    logo = nav.locator("[data-brand-logo]")
    expect(logo).to_be_visible()
    assert logo.evaluate("img => img.complete && img.naturalWidth > 0")
    expect(page.locator('link[rel="icon"]')).to_have_attribute("href", _LOGO)
    footer = page.locator("footer")
    expect(footer.locator("[data-footer-text]")).to_have_count(0)
    expect(footer.locator("a")).to_have_count(0)
    expect(footer.get_by_text("v9.9.9", exact=True)).to_be_visible()
    page.get_by_role("link", name="About", exact=True).click()
    expect(page).to_have_title("Acme Vault — About")
    expect(page.locator("h1")).to_have_text("About Acme Vault")
    expect(page.locator("main")).not_to_contain_text("psst-secret")
    url = create_whisper()
    page.goto(url)
    expect(page).to_have_title(re.compile(r"^Acme Vault — "))


@pytest.mark.browser_settings(
    PSST_BRAND_NAME="Acme Vault",
    PSST_BRAND_LOGO_URL=_LOGO,
    PSST_HIDE_NAV_BRAND_NAME=True,
    ENABLE_AUTH=True,
    ENABLE_LOCAL_LOGIN=True,
)
@pytest.mark.parametrize("path", ["/", "/login/"])
def test_hide_nav_brand_name_keeps_logo_and_accessible_name(page, app_url, path):
    page.goto(app_url + path)
    expect(page).to_have_title(re.compile(r"^Acme Vault"))
    home = page.get_by_role("link", name="Acme Vault", exact=True)
    expect(home.locator("[data-brand-logo]")).to_be_visible()
    name = home.locator("[data-nav-brand-name]")
    expect(name).to_have_class("sr-only")
    box = name.bounding_box()
    assert box["width"] <= 1 and box["height"] <= 1


def _deployment_rows(page):
    section = page.locator('section[aria-labelledby="deployment-features-heading"]')
    expect(section).to_be_visible()
    rows = section.locator("[data-deployment-feature]")
    return {
        rows.nth(i).get_attribute("data-deployment-feature"): rows.nth(i)
        for i in range(rows.count())
    }


def test_about_page_lists_deployment_features(page, app_url):
    page.goto(app_url + "/about")
    rows = _deployment_rows(page)
    assert list(rows) == [
        "sign_in",
        "email",
        "stats",
        "rich_text",
        "receive_history",
        "upload_limit",
        "storage",
    ]
    expect(rows["sign_in"].locator("[data-feature-status]")).to_have_text("Not used")
    expect(rows["email"].locator("[data-feature-status]")).to_have_text("Off")
    expect(rows["stats"]).to_contain_text("No usage statistics are collected.")
    expect(rows["upload_limit"].locator("[data-feature-status]")).to_have_text(
        re.compile(r"^\d+(\.\d)? (B|KB|MB|GB)$")
    )
    expect(rows["storage"].locator("[data-feature-status]")).to_have_text("Memory only")
    page.locator('select[name="language"]').select_option("da")
    rows = _deployment_rows(page)
    expect(rows["sign_in"].locator("[data-feature-status]")).to_have_text("Bruges ikke")


@pytest.mark.browser_settings(
    ENABLE_AUTH=True,
    PSST_FORCE_AUTH_VIEW=True,
    PSST_ENABLE_RECEIVE_ACCESS=True,
    PSST_FORCE_RECEIVE_ACCESS=True,
    PSST_ENABLE_API_TOKENS=True,
    PSST_ENABLE_STATS=True,
    PSST_ENABLE_EMAIL=True,
    ABOUT_PAGE_PERSISTENCE_ENABLED=True,
)
def test_about_page_reflects_enabled_deployment_features(page, app_url):
    page.goto(app_url + "/about")
    rows = _deployment_rows(page)
    assert list(rows) == [
        "sign_in",
        "view_auth",
        "submit_auth",
        "receive_access",
        "api_tokens",
        "email",
        "stats",
        "rich_text",
        "receive_history",
        "upload_limit",
        "storage",
    ]
    statuses = {
        "view_auth": "Sign-in required",
        "submit_auth": "Link only",
        "receive_access": "Always on",
        "api_tokens": "Available",
        "email": "Available",
        "stats": "On",
        "storage": "Saved to disk",
    }
    for key, status in statuses.items():
        expect(rows[key].locator("[data-feature-status]")).to_have_text(status)
    expect(rows["view_auth"]).to_have_attribute("data-state", "on")
    expect(rows["submit_auth"]).to_have_attribute("data-state", "off")


@pytest.mark.parametrize("language", ["en", "da", "cs", "sv", "fil"])
def test_language_switching_translates_html_and_javascript(page, app_url, language):
    page.goto(app_url)
    page.locator('select[name="language"]').select_option(language)
    expect(page.locator("html")).to_have_attribute("lang", language)
    with translation.override(language):
        heading = translation.gettext("Share a whisper")
    expect(page.locator("h1")).to_have_text(heading)
    page.locator("#encrypt-btn").click()
    message = "Please enter some content or select a file to encrypt."
    error = DjangoTranslation(language, domain="djangojs").gettext(message)
    expect(page.locator("#error")).to_have_text(error)
    page.reload()
    expect(page.locator("html")).to_have_attribute("lang", language)


@pytest.mark.browser_settings(PSST_ENABLE_STATS=True)
def test_statistics_live_totals_and_all_ranges(page, app_url, create_whisper):
    page.goto(app_url + "/stats")
    expect(page.get_by_text("No whispers submitted in this period.")).to_be_visible()
    send_url = create_whisper()
    _reveal(page, send_url)
    expect(page.locator("#decrypted-content")).to_be_visible()
    submit_url, receive_url = create_whisper(kind="receive")
    page.goto(app_url + "/stats")
    expect(page.locator("dl").first.locator("dd")).to_have_text(["1", "1", "0", "1"])
    _submit(page, submit_url)
    _reveal(page, receive_url)
    expect(page.locator("#decrypted-content")).to_be_visible()
    page.goto(app_url + "/stats")
    expect(page.locator("dl").first.locator("dd")).to_have_text(["2", "1", "1", "2"])
    for preset in ("1d", "1w", "1m", "3m", "6m", "1y"):
        page.locator("#stats-range").select_option(preset)
        expect(page).to_have_url(app_url + "/stats?range=" + preset)
        expect(page.locator("dl").first.locator("dd")).to_have_text(
            ["2", "1", "1", "2"]
        )
    page.get_by_text("Daily totals", exact=True).last.click()
    expect(page.locator("table")).to_be_visible()
    page.goto(app_url + "/stats?range=invalid")
    expect(page.locator("#stats-range")).to_have_value("1w")
    assert HourlyWhisperStats.objects.count() == 1


@pytest.mark.browser_settings(
    PSST_ENABLE_EMAIL=True,
    MAILERS={"default": {"BACKEND": "django.core.mail.backends.locmem.EmailBackend"}},
)
@pytest.mark.parametrize("kind", ["send", "receive"])
def test_email_notifications_exclude_keys_and_plaintext(
    page, create_whisper, mailoutbox, kind
):
    plaintext = "EMAIL-PRIVACY-CANARY-32918"
    result = create_whisper(
        kind=kind, content=plaintext, notify_email="notification@example.com"
    )
    if kind == "receive":
        assert not mailoutbox
        submit_url, view_url = result
        _submit(page, submit_url, content=plaintext)
    else:
        view_url = result
    assert len(mailoutbox) == 1
    message = mailoutbox[0]
    assert message.to == ["notification@example.com"]
    body = message.body + "".join(
        alternative.content for alternative in message.alternatives
    )
    assert view_url.split("#")[0] in body
    assert urlsplit(view_url).fragment not in body
    assert plaintext not in body


_DATA_LOGO = (
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4"
    "2mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


@pytest.mark.browser_settings(
    PSST_ENABLE_EMAIL=True,
    MAILERS={"default": {"BACKEND": "django.core.mail.backends.locmem.EmailBackend"}},
    PSST_BRAND_LOGO_URL=_DATA_LOGO,
)
def test_data_logo_is_inlined_in_notification_email(page, create_whisper, mailoutbox):
    create_whisper(notify_email="notification@example.com")
    expect(page.locator("[data-brand-logo]").first).to_have_attribute("src", _DATA_LOGO)
    (message,) = mailoutbox
    html = message.alternatives[0].content
    assert 'src="cid:brand-logo@psst-secret"' in html
    assert "data:image" not in html
    parsed = email.message_from_bytes(
        message.message().as_bytes(), policy=email.policy.default
    )
    (logo,) = [
        part
        for part in parsed.walk()
        if part.get("Content-ID") == "<brand-logo@psst-secret>"
    ]
    assert logo.get_content_type() == "image/png"
    assert logo.get_content_disposition() == "inline"
    assert logo.get_content() == base64.b64decode(_DATA_LOGO.partition(",")[2])


@pytest.mark.parametrize("width,height", [(390, 844), (1280, 800)])
def test_responsive_round_trip_and_assets(page, create_whisper, width, height):
    page.set_viewport_size({"width": width, "height": height})
    errors = []
    assets = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on(
        "response",
        lambda response: (
            assets.append(response) if "/static/" in response.url else None
        ),
    )
    url = create_whisper(content="Responsive browser whisper")
    _reveal(page, url)
    expect(page.locator("#decrypted-content")).to_have_text(
        "Responsive browser whisper"
    )
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    assert assets
    assert all(response.status == 200 for response in assets)
    assert not errors


def test_create_another_whisper(page, create_whisper, app_url):
    create_whisper()
    page.get_by_role("button", name="Create another whisper", exact=True).click()
    expect(page).to_have_url(app_url + "/")
    expect(page.locator("#whisper")).to_have_value("")
    expect(page.locator("#result")).to_be_hidden()


@pytest.mark.parametrize("kind", ["send", "receive"])
def test_clipboard_links_and_decrypted_content(
    page, create_whisper, browser_name, kind
):
    if browser_name == "chromium":
        page.context.grant_permissions(["clipboard-read", "clipboard-write"])
    if browser_name == "webkit":
        page.context.grant_permissions(["clipboard-read"])
    result = create_whisper(kind=kind)
    if kind == "receive":
        submit_url, view_url = result
        for button, url in (
            ("#copy-submit-btn", submit_url),
            ("#copy-view-btn", view_url),
        ):
            page.locator(button).click()
            expect(page.locator(button)).to_have_text("Copied!")
            assert page.evaluate("navigator.clipboard.readText()") == url
        _submit(page, submit_url)
        content = "A reply encrypted in the sender's browser"
    else:
        view_url = result
        page.locator("#copy-btn").click()
        expect(page.locator("#copy-btn")).to_have_text("Copied!")
        assert page.evaluate("navigator.clipboard.readText()") == view_url
        content = "A private browser-only whisper"
    _reveal(page, view_url)
    expect(page.locator("#decrypted-content")).to_have_text(content)
    page.get_by_role("button", name="Copy", exact=True).click()
    assert page.evaluate("navigator.clipboard.readText()") == content


@pytest.mark.parametrize("payload", ["Legacy plaintext", '{"unexpected": "envelope"}'])
def test_legacy_text_envelopes(page, app_url, payload):
    page.goto(app_url)
    encrypted = page.evaluate(
        """async plaintext => {
        const key = await PsstCrypto.generateKey();
        const authorization = await PsstCrypto.generateRevealAuthorization();
        const encrypted = await PsstCrypto.encryptContent(plaintext, key);
        const response = await fetch('/api/v1/whisper', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
                ...encrypted, expiry: '1d', reveal_token_hash: authorization.tokenHash
            })
        });
        const data = await response.json();
        return data.url + PsstCrypto.revealFragment(key, authorization.token);
    }""",
        payload,
    )
    _reveal(page, encrypted)
    expect(page.locator("#decrypted-content")).to_have_text(payload)


def test_legacy_file_sanitizes_filename(page, create_whisper):
    url = create_whisper()
    _reveal(page, url)
    expect(page.locator("#decrypted-content")).to_be_visible()
    page.evaluate(
        "handleDecrypted",
        json.dumps(
            {
                "type": "file",
                "filename": "../../private.txt",
                "mimetype": "text/plain",
                "data": "cHJpdmF0ZQ==",
            }
        ),
    )
    with page.expect_download() as download_info:
        page.locator("#decrypted-file-list button").click()
    assert download_info.value.suggested_filename == "_.._private.txt"


def test_encrypted_html_is_rendered_as_text(page, create_whisper):
    content = '<img src=x onerror="window.whisperXss=true"><script>window.whisperXss=true</script>'
    url = create_whisper(content=content)
    _reveal(page, url)
    expect(page.locator("#decrypted-content")).to_have_text(content)
    expect(
        page.locator("#decrypted-content img, #decrypted-content script")
    ).to_have_count(0)
    assert page.evaluate("window.whisperXss === undefined")
