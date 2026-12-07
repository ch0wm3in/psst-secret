(() => {
    const key = 'psst-theme';
    const themes = new Set(['dark', 'light', 'terminal', 'high-contrast', 'dracula']);
    const root = document.documentElement;

    function restoreTheme() {
        try {
            const saved = localStorage.getItem(key);
            if (saved !== null && !themes.has(saved)) {
                console.warn('Ignoring an unknown theme preference.');
            }
            root.dataset.theme = themes.has(saved) ? saved : 'dark';
        } catch (error) {
            if (error.name !== 'SecurityError') throw error;
            console.warn('Unable to read the saved theme preference.', error);
        }
    }

    // This script runs synchronously in the head, before the stylesheet and body.
    restoreTheme();

    document.addEventListener('DOMContentLoaded', () => {
        const select = document.getElementById('theme-selector');
        if (!select) return;
        select.value = root.dataset.theme;
        select.closest('label').hidden = false;

        select.addEventListener('change', () => {
            const apply = () => { root.dataset.theme = select.value; };
            const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
            if (document.startViewTransition && !still) document.startViewTransition(apply);
            else apply();
            try {
                localStorage.setItem(key, select.value);
            } catch (error) {
                if (!['SecurityError', 'QuotaExceededError'].includes(error.name)) throw error;
                console.warn('Unable to save the theme preference.', error);
            }
        });

        window.addEventListener('pageshow', event => {
            if (event.persisted) {
                restoreTheme();
                select.value = root.dataset.theme;
            }
        });
    });
})();
