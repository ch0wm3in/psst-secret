import pytest
from django.core.cache import cache
from django.test.testcases import QuietWSGIRequestHandler
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import expect
from pytest_django.live_server_helper import LiveServer

from whispers.tests.test_whisper import _patch_redis


class BrowserRequestHandler(QuietWSGIRequestHandler):
    timeout = 1


@pytest.fixture(scope="session")
def base_url(pytestconfig):
    # Overrides pytest-playwright's _BaseUrlFallback.base_url instance method (PytestRemovedIn10Warning).
    return pytestconfig.getoption("--base-url") or pytestconfig.getini("base_url") or None


@pytest.fixture(scope="session", autouse=True)
def browser_environment(pytestconfig):
    if any(pytestconfig.getoption(flag) for flag in ("--browser-tests", "--browser-smoke", "--browser-complementary")):
        with pytest.MonkeyPatch.context() as environment:
            environment.setenv("DJANGO_ALLOW_ASYNC_UNSAFE", "true")
            yield
    else:
        yield


@pytest.fixture
def browser_app(settings, transactional_db, request):
    settings.ENABLE_AUTH = False
    settings.MIDDLEWARE = [
        middleware for middleware in settings.MIDDLEWARE if middleware != "whispers.middleware.LoginRequiredMiddleware"
    ]
    settings.PSST_ENABLE_EMAIL = False
    settings.PSST_ENABLE_STATS = False
    settings.PSST_ENABLE_RICH_TEXT = False
    settings.PSST_ENABLE_RECEIVE_ACCESS = False
    settings.PSST_RECEIVE_ACCESS_DEFAULT = False
    settings.PSST_FORCE_RECEIVE_ACCESS = False
    settings.PSST_FORCE_AUTH_VIEW = False
    settings.PSST_FORCE_AUTH_SUBMIT = False
    settings.LANGUAGE_CODE = "en"
    settings.ALLOWED_HOSTS = ["localhost", "127.0.0.1", "testserver"]
    overrides = request.node.get_closest_marker("browser_settings")
    if overrides:
        for name, value in overrides.kwargs.items():
            setattr(settings, name, value)
    cache.clear()
    patcher, redis = _patch_redis()
    with patcher:
        yield redis
    cache.clear()


@pytest.fixture
def live_server(browser_app):
    server = LiveServer("localhost")
    server.thread.httpd.RequestHandlerClass = BrowserRequestHandler
    server.thread.httpd.daemon_threads = False
    try:
        yield server
    finally:
        server.stop()


@pytest.fixture
def app_url(browser_app, live_server):
    return live_server.url


@pytest.fixture
def context(app_url, new_context):
    return new_context()


@pytest.fixture
def page(page):
    # Firefox occasionally drops Playwright's "load" lifecycle event when the
    # response is fast, so goto() hangs on a fully rendered page. Wait for the
    # commit and then poll readyState in the new document instead.
    goto, reload = page.goto, page.reload

    def mark_current_document():
        try:
            page.evaluate("window.__psstPreviousDocument = true")
        except PlaywrightError:
            pass

    def wait_for_load(response, timeout):
        if response is None:
            # Same-document (fragment-only) navigation: nothing new to load.
            return response
        page.wait_for_function(
            "!window.__psstPreviousDocument && document.readyState === 'complete'",
            timeout=timeout,
        )
        return response

    def navigate(url, *, timeout=None, wait_until=None, **kwargs):
        if wait_until is not None:
            return goto(url, timeout=timeout, wait_until=wait_until, **kwargs)
        mark_current_document()
        response = goto(url, timeout=timeout, wait_until="commit", **kwargs)
        return wait_for_load(response, timeout)

    def refresh(*, timeout=None, wait_until=None):
        if wait_until is not None:
            return reload(timeout=timeout, wait_until=wait_until)
        mark_current_document()
        return wait_for_load(reload(timeout=timeout, wait_until="commit"), timeout)

    page.goto = navigate
    page.reload = refresh
    return page


EXPIRY_STOPS = ["5m", "1h", "1d", "1w", "1M"]
MAX_VIEWS_STOPS = [1, 3, 5, 10, 0]


def set_whisper_option(page, name, value):
    """Set expiry or max views on the create page's sliders; other view counts are typed."""
    if name == "expiry":
        page.locator("#expiry").fill(str(EXPIRY_STOPS.index(value)))
    elif int(value) in MAX_VIEWS_STOPS:
        page.locator("#max-views").fill(str(MAX_VIEWS_STOPS.index(int(value))))
    else:
        page.locator("#max-views-custom").fill(str(value))


@pytest.fixture
def create_whisper(page, app_url):
    def create(kind="send", content="A private browser-only whisper", files=None, **fields):
        page.goto(app_url)
        if kind == "receive":
            page.locator("#tab-receive").click()
        elif files:
            page.locator("#tab-file").click()
            page.locator("#file-input").set_input_files(files)
        else:
            page.locator("#whisper").fill(content)
        for name, value in fields.items():
            if name in ("expiry", "max_views"):
                set_whisper_option(page, name, value)
                continue
            page.locator("#advanced-options").evaluate("element => element.open = true")
            field = page.locator("#" + name.replace("_", "-"))
            if isinstance(value, bool):
                field.set_checked(value)
            else:
                field.fill(str(value))
        if kind == "receive":
            page.locator("#request-btn").click()
            expect(page.locator("#receive-result")).to_be_visible()
            return (
                page.locator("#submit-url").input_value(),
                page.locator("#view-url").input_value(),
            )
        page.locator("#encrypt-btn").click()
        expect(page.locator("#result")).to_be_visible()
        return page.locator("#result-url").input_value()

    return create


@pytest.fixture
def verified_user(browser_app, django_user_model):
    from allauth.account.models import EmailAddress

    def create(username="browser-reader"):
        user = django_user_model.objects.create_user(
            username=username,
            email=f"{username}@example.com",
            password="Browser-login-password-42!",
        )
        EmailAddress.objects.create(user=user, email=user.email, verified=True, primary=True)
        return user

    return create


@pytest.fixture
def sign_in(page, app_url):
    def login(user):
        page.goto(app_url + "/login/")
        page.locator("#username").fill(user.username)
        page.locator("#password").fill("Browser-login-password-42!")
        page.locator('button[type="submit"]').click()
        expect(page).to_have_url(app_url + "/")

    return login
