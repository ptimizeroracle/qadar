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
     5. "The Reconstruction" — 2D forensic-packet rebuild loop.
        The choreography is 100% CSS keyframes (opacity + 2D transform
        only — NO perspective / preserve-3d, which caused the v4/v5
        scroll regressions). JS only governs play/pause to save battery
        + avoid offscreen work AND drives the status-text cycle so the
        header reads in sync with the loop:
          reconstructing → CHAIN BROKEN → CHAIN INTACT → (loop)
          - IntersectionObserver: pause when off screen.
          - visibilitychange: pause when the tab is hidden.
        Reduced motion: the CSS renders a frozen composed still (full
        chain + VERIFIED + CHAIN INTACT); we never add .is-running and
        set the status to the resolved text once.
        The whole .recon-scene is aria-hidden; the sr-only #procedure-desc
        carries the meaning for non-visual users.
     -------------------------------------------------------- */
  var reconScene = document.querySelector('.recon-scene');
  if (reconScene) {
    var statusEl = document.getElementById('recon-status');

    // Loop length MUST match the CSS keyframe duration (14s).
    var LOOP_MS = 14000;
    // Status beats, as fractions of the loop [0..1):
    //   0.00–0.55  reconstructing…
    //   0.55–0.78  CHAIN BROKEN (tamper stamp visible)
    //   0.78–0.94  CHAIN INTACT · COMPLETE (banner visible)
    //   0.94–1.00  (fade/reset)
    function setStatus(frac) {
      if (!statusEl) return;
      statusEl.classList.remove('is-broken', 'is-done');
      if (frac >= 0.94) {
        statusEl.textContent = 'reconstructing\u2026';
      } else if (frac >= 0.78) {
        statusEl.textContent = 'CHAIN INTACT \u00b7 COMPLETE';
        statusEl.classList.add('is-done');
      } else if (frac >= 0.55) {
        statusEl.textContent = 'CHAIN BROKEN \u2014 TAMPER DETECTED';
        statusEl.classList.add('is-broken');
      } else {
        statusEl.textContent = 'reconstructing\u2026';
      }
    }

    var canRun = !prefersReduced
      && 'IntersectionObserver' in window
      && typeof document.visibilityState !== 'undefined';

    if (canRun) {
      var playing = false;
      var statusTimer = null;

      function clearStatusTimer() {
        if (statusTimer !== null) {
          cancelAnimationFrame(statusTimer);
          statusTimer = null;
        }
      }

      function startStatusCycle() {
        clearStatusTimer();
        var startTs = null;
        function tick(ts) {
          if (startTs === null) startTs = ts;
          var elapsed = (ts - startTs) % LOOP_MS;
          setStatus(elapsed / LOOP_MS);
          statusTimer = requestAnimationFrame(tick);
        }
        statusTimer = requestAnimationFrame(tick);
      }

      function setPlaying(on) {
        if (on && !playing) {
          reconScene.classList.add('is-running');
          playing = true;
          startStatusCycle();
        } else if (!on && playing) {
          reconScene.classList.remove('is-running');
          playing = false;
          clearStatusTimer();
        }
      }

      // Only animate while the scene is actually on screen.
      var reconObserver = new IntersectionObserver(function (entries) {
        entries.forEach(function (entry) {
          setPlaying(entry.isIntersecting && !document.hidden);
        });
      }, { threshold: 0.12, rootMargin: '0px 0px -5% 0px' });
      reconObserver.observe(reconScene);

      // Pause on tab hide, resume on tab show (if still on screen).
      document.addEventListener('visibilitychange', function () {
        if (document.hidden) {
          setPlaying(false);
        } else {
          var rect = reconScene.getBoundingClientRect();
          var inView = rect.top < window.innerHeight && rect.bottom > 0;
          setPlaying(inView);
        }
      });
    } else {
      // Reduced motion / no IO: set the resolved still status once.
      if (statusEl) {
        statusEl.textContent = 'CHAIN INTACT \u00b7 COMPLETE';
        statusEl.classList.add('is-done');
      }
      // CSS reduced-motion block shows the composed still; no .is-running added.
    }
  }
})();
