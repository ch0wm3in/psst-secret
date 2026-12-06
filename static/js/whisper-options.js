// Create-page options: the expiry and destroy-after sliders (each maps its position to a value
// through data-values; crypto.js reads them on create) and the Advanced Options summary.
(function () {
    function clampViews(value) {
        return Math.min(Math.max(parseInt(value, 10) || 1, 1), 100);
    }

    function readout(range) {
        return range.closest('[data-psst-range]').querySelector('[data-range-readout]');
    }

    function setFill(range) {
        range.style.setProperty('--psst-range-fill', (range.value - range.min) / (range.max - range.min));
        range.parentElement.querySelectorAll('.psst-range-ticks > span').forEach((tick, i) => {
            tick.toggleAttribute('data-passed', i <= Number(range.value));
        });
    }

    function renderExpiry(range) {
        const stop = range.parentElement.querySelectorAll('[data-stop]')[range.value];
        const text = stop ? stop.dataset.stop : '';
        range.setAttribute('aria-valuetext', text);
        readout(range).textContent = text;
        setFill(range);
    }

    // count is the exact number of views, or 0 for unlimited (the slider's last stop).
    function renderMaxViews(range, num, count) {
        const unlimited = count === 0;
        num.classList.toggle('hidden', unlimited);
        readout(range).textContent = unlimited ? gettext('Unlimited views') : ngettext('view', 'views', count);
        let label;
        if (unlimited) label = range.dataset.labelUnlimited;
        else if (count === 1) label = range.dataset.labelBurn;
        else label = interpolate(ngettext('%s view', '%s views', count), [count]);
        range.setAttribute('aria-valuetext', label);
        const seal = document.querySelector('[data-seal-label]');
        if (seal) seal.textContent = label;
        setFill(range);
    }

    function init() {
        const expiry = document.getElementById('expiry');
        const maxViews = document.getElementById('max-views');
        const num = document.getElementById('max-views-custom');
        if (expiry) {
            expiry.addEventListener('input', () => renderExpiry(expiry));
            renderExpiry(expiry);
        }
        if (!maxViews || !num) return;
        const stops = maxViews.dataset.values.split(',').map(Number);

        function onSlide() {
            const count = stops[maxViews.value];
            if (count > 0) num.value = count;
            renderMaxViews(maxViews, num, count);
        }

        // A typed count moves the thumb to the nearest preset at or below it.
        function onType() {
            const count = clampViews(num.value);
            let index = 0;
            stops.forEach((stop, i) => {
                if (stop > 0 && count >= stop) index = i;
            });
            maxViews.value = index;
            renderMaxViews(maxViews, num, count);
        }

        maxViews.addEventListener('input', onSlide);
        num.addEventListener('input', onType);
        num.addEventListener('change', () => { num.value = clampViews(num.value); });
        onSlide();
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();

    // Advanced Options summary: one chip per setting that states its value while the section is
    // closed; clicking a chip opens the section on that setting.
    function initAdvancedSummary() {
        const details = document.getElementById('advanced-options');
        const summary = document.getElementById('advanced-summary');
        if (!details || !summary) return;
        const byId = id => document.getElementById(id);
        const value = id => (byId(id) ? byId(id).value.trim() : '');
        const checked = id => !!(byId(id) && byId(id).checked);
        const receiving = () => byId('tab-receive') && byId('tab-receive').getAttribute('aria-pressed') === 'true';

        const chips = {
            password: () => (value('password')
                ? [true, gettext('Password set')]
                : [false, gettext('No password')]),
            network: () => (value('allowed-cidr')
                ? [true, interpolate(gettext('Only %s'), [value('allowed-cidr')])]
                : [false, gettext('Any network')]),
            'sign-in': chip => {
                const receive = receiving();
                const on = receive
                    ? chip.dataset.forcedSubmit === '1' || checked('require-auth-submit')
                    : chip.dataset.forcedView === '1' || checked('require-auth-view');
                chip.dataset.advTarget = receive ? 'require-auth-submit' : 'require-auth-view';
                if (receive) return on ? [true, gettext('Signed-in senders only')] : [false, gettext('Anyone can submit')];
                return on ? [true, gettext('Signed-in viewers only')] : [false, gettext('Anyone with the link')];
            },
            readers: chip => {
                chip.classList.toggle('hidden', !receiving());
                return checked('creator-only')
                    ? [true, gettext('Only me and approved readers')]
                    : [false, gettext('Anyone with the view link')];
            },
            email: () => (value('notify-email')
                ? [true, interpolate(gettext('Notify %s'), [value('notify-email')])]
                : [false, gettext('No email')]),
        };

        function render() {
            summary.querySelectorAll('[data-adv-chip]').forEach(chip => {
                const [on, text] = chips[chip.dataset.advChip](chip);
                chip.toggleAttribute('data-on', on);
                chip.querySelector('[data-chip-text]').textContent = text;
                chip.title = text;
            });
        }

        summary.addEventListener('click', event => {
            const chip = event.target.closest('[data-adv-chip]');
            if (!chip) return;
            details.open = true;
            const target = byId(chip.dataset.advTarget);
            if (target && !target.disabled) {
                target.focus({ preventScroll: true });
                target.scrollIntoView({ block: 'nearest' });
            }
        });
        // Values also change from code (mode switch, password generator), so refresh after any interaction.
        ['input', 'change', 'click'].forEach(type => document.addEventListener(type, () => requestAnimationFrame(render)));
        if (byId('tab-receive')) {
            new MutationObserver(render).observe(byId('tab-receive'), { attributes: true, attributeFilter: ['aria-pressed'] });
        }
        render();
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initAdvancedSummary);
    else initAdvancedSummary();
})();
