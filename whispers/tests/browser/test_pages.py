import json
import re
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


@pytest.mark.smoke
@pytest.mark.browser_settings(PSST_ENABLE_STATS=True, PSST_ENABLE_RICH_TEXT=True, PSST_ENABLE_THEMES=True)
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
    expect(html).to_have_attribute("data-theme", "high-contrast")
    for element in (body, selector, page.locator("#tab-text")):
        assert _contrast_ratio(element.evaluate(colors)) >= 7


@pytest.mark.browser_settings(ENABLE_AUTH=True, ENABLE_LOCAL_LOGIN=True, PSST_ENABLE_THEMES=True)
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


@pytest.mark.browser_settings(PSST_ENABLE_THEMES=False, ENABLE_AUTH=True, ENABLE_LOCAL_LOGIN=True)
def test_themes_can_be_disabled(page, app_url):
    page.goto(app_url)
    page.evaluate("localStorage.setItem('psst-theme', 'light')")

    for path in ("/", "/login/"):
        page.goto(app_url + path)
        expect(page.get_by_role("combobox", name="Theme")).to_have_count(0)
        expect(page.locator("html")).to_have_attribute("data-theme", "dark")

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


@pytest.mark.parametrize(
    "language",
    ["en", pytest.param("da", marks=pytest.mark.smoke), "cs", "sv", "fil"],
)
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
    page.locator("#stats-range").select_option("1d")
    expect(page).to_have_url(app_url + "/stats?range=1d")
    expect(page.locator("dl").first.locator("dd")).to_have_text(["2", "1", "1", "2"])
    page.goto(app_url + "/stats?range=invalid")
    expect(page.locator("#stats-range")).to_have_value("1w")
    assert HourlyWhisperStats.objects.count() == 1


@pytest.mark.smoke
@pytest.mark.browser_settings(
    PSST_ENABLE_EMAIL=True,
    MAILERS={"default": {"BACKEND": "django.core.mail.backends.locmem.EmailBackend"}},
)
@pytest.mark.parametrize("kind", ["send", "receive"])
def test_email_notifications_exclude_keys_and_plaintext(page, create_whisper, mailoutbox, kind):
    plaintext = "EMAIL-PRIVACY-CANARY-32918"
    result = create_whisper(kind=kind, content=plaintext, notify_email="notification@example.com")
    if kind == "receive":
        assert not mailoutbox
        submit_url, view_url = result
        _submit(page, submit_url, content=plaintext)
    else:
        view_url = result
    assert len(mailoutbox) == 1
    message = mailoutbox[0]
    assert message.to == ["notification@example.com"]
    body = message.body + "".join(alternative.content for alternative in message.alternatives)
    assert view_url.split("#")[0] in body
    assert urlsplit(view_url).fragment not in body
    assert plaintext not in body


def test_create_another_whisper(page, create_whisper, app_url):
    create_whisper()
    page.get_by_role("button", name="Create another whisper", exact=True).click()
    expect(page).to_have_url(app_url + "/")
    expect(page.locator("#whisper")).to_have_value("")
    expect(page.locator("#result")).to_be_hidden()


@pytest.mark.parametrize("kind", ["send", "receive"])
def test_clipboard_links_and_decrypted_content(page, create_whisper, browser_name, kind):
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
    expect(page.get_by_role("button", name="Copy options")).to_have_count(0)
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


@pytest.mark.smoke
def test_encrypted_html_is_rendered_as_text(page, create_whisper):
    content = '<img src=x onerror="window.whisperXss=true"><script>window.whisperXss=true</script>'
    url = create_whisper(content=content)
    _reveal(page, url)
    expect(page.locator("#decrypted-content")).to_have_text(content)
    expect(page.locator("#decrypted-content img, #decrypted-content script")).to_have_count(0)
    assert page.evaluate("window.whisperXss === undefined")


def test_phone_navigation_menu(page, app_url):
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(app_url)
    about = page.get_by_role("link", name="About", exact=True)
    expect(about).to_be_hidden()
    menu = page.get_by_role("button", name="Menu")
    menu.click()
    expect(menu).to_have_attribute("aria-expanded", "true")
    page.keyboard.press("Escape")
    expect(about).to_be_hidden()
    menu.click()
    about.click()
    expect(page).to_have_url(re.compile(r"/about$"))
