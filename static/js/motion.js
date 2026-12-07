// Envelope motion: the page settles once, sealing prints the gold strip along the seal line,
// and revealing tears it open. Content stays visible when GSAP or motion is unavailable.
(function () {
    const gsap = window.gsap;
    if (!gsap) return;
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)');
    const ease = 'expo.out';

    function settle(root) {
        if (reduce.matches) return;
        const items = root.querySelectorAll('[data-settle]');
        if (!items.length) return;
        gsap.from(items, { y: 14, opacity: 0, duration: 0.7, ease, stagger: 0.06, clearProps: 'transform,opacity' });
    }

    function printStrip(el) {
        if (reduce.matches) return;
        const strips = el.matches('.psst-strip') ? [el] : el.querySelectorAll('.psst-strip');
        strips.forEach(strip => {
            gsap.fromTo(strip, { clipPath: 'inset(0 100% 0 0)' },
                { clipPath: 'inset(0 0% 0 0)', duration: 0.9, ease: 'power2.inOut', delay: 0.15, clearProps: 'clipPath' });
        });
    }

    function open(el) {
        if (reduce.matches) return;
        gsap.from(el, { y: 18, opacity: 0, filter: 'blur(4px)', duration: 0.6, ease, clearProps: 'transform,opacity,filter' });
        // A result that was just sealed on this page keeps its strip; it is not printed twice.
        if (!el.hasAttribute('data-sealed')) printStrip(el);
    }

    // Prints the gold strip along an envelope's seal line; resolves when done.
    function seal(envelope) {
        const line = envelope && envelope.querySelector('[data-seal]');
        if (!line) return Promise.resolve();
        line.setAttribute('data-sealing', '');
        if (reduce.matches) {
            line.style.setProperty('--psst-print', '100%');
            return Promise.resolve();
        }
        return new Promise(resolve => {
            gsap.fromTo(line, { '--psst-print': '0%' },
                { '--psst-print': '100%', duration: 0.45, ease: 'power2.inOut', onComplete: resolve });
            setTimeout(resolve, 900);
        });
    }

    // Tears the envelope's strip open; resolves when done (immediately without motion).
    function tear(envelope) {
        if (!envelope || reduce.matches) return Promise.resolve();
        const strip = envelope.querySelector('.psst-strip');
        // A page that morphs into the next one keeps its flap still, so the morph starts from rest.
        const morphs = 'CSSViewTransitionRule' in window && envelope.closest('[data-view-transition]');
        const flap = morphs ? null : envelope.querySelector('[data-flap]');
        const tl = gsap.timeline();
        if (strip) tl.fromTo(strip, { '--psst-tear': '0%' }, { '--psst-tear': '100%', duration: 0.45, ease: 'power3.in' });
        if (flap) tl.to(flap, { y: -8, opacity: 0.5, duration: 0.3, ease }, '-=0.12');
        return new Promise(resolve => {
            tl.eventCallback('onComplete', resolve);
            setTimeout(resolve, 900);
        });
    }

    // Containers that scripts unhide (results, decrypted content) open as they appear.
    function watch(el) {
        let hidden = el.classList.contains('hidden');
        new MutationObserver(() => {
            const now = el.classList.contains('hidden');
            if (hidden && !now) open(el);
            hidden = now;
        }).observe(el, { attributes: true, attributeFilter: ['class'] });
    }

    function init() {
        settle(document);
        document.querySelectorAll('[data-motion="open"]').forEach(watch);
        document.querySelectorAll('[data-motion="print"]').forEach(printStrip);
    }

    window.PsstMotion = { seal, tear };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
})();
