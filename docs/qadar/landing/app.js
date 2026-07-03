/* ============================================================
   Qadar — Landing v3 "EVIDENCE DOSSIER"
   Document behaviour: stamps that slam down, redaction reveals,
   mobile nav. No canvas, no particles, no ambient animation.
   Respects prefers-reduced-motion throughout.
   ============================================================ */
(function () {
  'use strict';

  var prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* --------------------------------------------------------
     1. Stamp slam — IntersectionObserver triggers the rubber-stamp
        "landing" animation when a stamp scrolls into view.
        Under reduced motion, stamps are already present (CSS final state).
     -------------------------------------------------------- */
  var stamps = document.querySelectorAll('.reveal-stamp');

  if (prefersReduced || !('IntersectionObserver' in window)) {
    // No motion: show stamps immediately in final state.
    stamps.forEach(function (el) { el.classList.add('is-stamped'); });
  } else {
    var stampObserver = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-stamped');
          stampObserver.unobserve(entry.target);
        }
      });
    }, { threshold: 0.45, rootMargin: '0px 0px -8% 0px' });

    stamps.forEach(function (el) { stampObserver.observe(el); });

    // Hero stamp: it is the page's signature "hero moment" but on initial load
    // typically only its lower portion sits inside the viewport, so it may not
    // reach the 0.45 intersection threshold and would render invisible until the
    // user scrolls. Slam it down shortly after load so the dossier identity lands
    // immediately, then let the observer own it for any edge cases (reduced-motion
    // already handled above where it is stamped instantly).
    var heroStamp = document.querySelector('.stamp--hero.reveal-stamp');
    if (heroStamp && !heroStamp.classList.contains('is-stamped')) {
      setTimeout(function () { heroStamp.classList.add('is-stamped'); }, 350);
    }
  }

  /* --------------------------------------------------------
     2. Redaction reveal — the content-partial ceiling shown literally.
        Bars are focusable (tabindex=0, role=button). On hover OR focus,
        reveal what is redacted from Qadar's view. Keyboard-accessible.
        Data attribute: data-reveal="<target-class>" on the bar.
     -------------------------------------------------------- */
  var bars = document.querySelectorAll('.redact-bar[data-reveal]');

  function getHost(bar) {
    return bar.closest('.reveal-host');
  }
  function reveal(bar) {
    var host = getHost(bar);
    if (host) host.classList.add('is-revealed');
    bar.setAttribute('aria-expanded', 'true');
  }
  function hide(bar) {
    var host = getHost(bar);
    if (host) host.classList.remove('is-revealed');
    bar.setAttribute('aria-expanded', 'false');
  }
  function isRevealed(bar) {
    var host = getHost(bar);
    return host && host.classList.contains('is-revealed');
  }

  bars.forEach(function (bar) {
    bar.setAttribute('aria-expanded', 'false');
    bar.addEventListener('mouseenter', function () { reveal(bar); });
    bar.addEventListener('mouseleave', function () { hide(bar); });
    bar.addEventListener('focus', function () { reveal(bar); });
    bar.addEventListener('blur', function () { hide(bar); });
    // Toggle on Enter/Space for keyboard-only users
    bar.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        if (isRevealed(bar)) { hide(bar); } else { reveal(bar); }
      }
    });
  });

  /* --------------------------------------------------------
     3. Mobile nav toggle
     -------------------------------------------------------- */
  var toggle = document.querySelector('.nav-toggle');
  var navLinks = document.getElementById('nav-links');

  if (toggle && navLinks) {
    toggle.addEventListener('click', function () {
      var open = navLinks.classList.toggle('is-open');
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
    // Close on link click (mobile)
    navLinks.querySelectorAll('a').forEach(function (link) {
      link.addEventListener('click', function () {
        navLinks.classList.remove('is-open');
        toggle.setAttribute('aria-expanded', 'false');
      });
    });
  }

  /* --------------------------------------------------------
     4. Subtle paper "typing" micro-interaction on the cover lede —
        only the first paragraph types in once on load, under motion.
        Purely cosmetic; fails closed to static text if JS disabled.
     -------------------------------------------------------- */
  // Intentionally minimal: the dossier identity comes from stamps and
  // redaction, not typewriter gimmicks. Kept here as a hook if desired.

  /* --------------------------------------------------------
     5. "The Procedure" — CSS-3D evidence-table loop controller.
        The choreography itself is 100% CSS keyframes (GPU transforms/opacity).
        JS only governs play/pause to save battery + avoid offscreen work:
          - IntersectionObserver: pause when the scene scrolls out of view.
          - visibilitychange: pause when the tab is hidden.
        Reduced motion: the CSS renders a frozen composed still; we never add
        the .is-running class, so no keyframes run.
        The whole .pc-scene is aria-hidden; the sr-only #procedure-desc
        carries the meaning for non-visual users.
     -------------------------------------------------------- */
  var procedureScene = document.querySelector('.pc-scene');
  if (procedureScene) {
    // Under reduced motion the frozen still is already correct (CSS handles it);
    // do nothing — never start the loop.
    var canRun = !prefersReduced
      && 'IntersectionObserver' in window
      && typeof document.visibilityState !== 'undefined';

    if (canRun) {
      var playing = false;

      function setPlaying(on) {
        if (on && !playing) {
          procedureScene.classList.add('is-running');
          playing = true;
        } else if (!on && playing) {
          procedureScene.classList.remove('is-running');
          playing = false;
        }
      }

      // Only animate while the scene is actually on screen.
      var procObserver = new IntersectionObserver(function (entries) {
        entries.forEach(function (entry) {
          setPlaying(entry.isIntersecting && !document.hidden);
        });
      }, { threshold: 0.12, rootMargin: '0px 0px -5% 0px' });
      procObserver.observe(procedureScene);

      // Pause on tab hide, resume on tab show (if still on screen).
      document.addEventListener('visibilitychange', function () {
        if (document.hidden) {
          setPlaying(false);
        } else {
          // re-evaluate intersection; the observer also fires on return to tab
          var rect = procedureScene.getBoundingClientRect();
          var inView = rect.top < window.innerHeight && rect.bottom > 0;
          setPlaying(inView);
        }
      });
    }
    // If canRun is false (reduced motion / no IO), the CSS reduced-motion
    // block already shows the composed still and no class is added.
  }
})();
