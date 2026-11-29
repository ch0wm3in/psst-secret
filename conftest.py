import pytest


def pytest_addoption(parser):
    parser.addoption(
        "--browser-tests",
        action="store_true",
        help="Run all Playwright browser tests (smoke and complementary)",
    )
    parser.addoption(
        "--browser-smoke",
        action="store_true",
        help="Run Playwright smoke tests",
    )
    parser.addoption(
        "--browser-complementary",
        action="store_true",
        help="Run complementary Playwright browser tests",
    )


def _keep_browser_item(item, run_smoke, run_complementary):
    if "browser" not in item.keywords:
        return True
    return run_smoke if "smoke" in item.keywords else run_complementary


def pytest_collection_modifyitems(config, items):
    for item in items:
        if "browser" in item.keywords and "smoke" not in item.keywords:
            item.add_marker(pytest.mark.complementary)

    run_all = config.getoption("--browser-tests")
    run_smoke = run_all or config.getoption("--browser-smoke")
    run_complementary = run_all or config.getoption("--browser-complementary")
    if run_smoke and run_complementary:
        return

    if not run_smoke and not run_complementary:
        skip = pytest.mark.skip(
            reason="Enable Playwright tests with --browser-smoke or --browser-tests"
        )
        for item in items:
            if "browser" in item.keywords:
                item.add_marker(skip)
        return

    kept, deselected = [], []
    for item in items:
        target = (
            kept
            if _keep_browser_item(item, run_smoke, run_complementary)
            else deselected
        )
        target.append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = kept
