(function() {
  'use strict';

  var PROXY_HOST = window.__PROXY_HOST || location.host;
  var HAS_SESSION = !!window.__JN_HAS_SESSION;

  function isStealthWriterHost(host) {
    host = String(host || '').toLowerCase();
    return /\.stealthwriter\.ai$/.test(host) || host === 'stealthwriter.ai';
  }

  var BLOCKED_RE = /(\/billing|\/subscription|\/settings|\/account|\/pricing|\/logout|\/upgrade|\/upgrade-plan|\/change-plan)/i;
  var SIGNOUT_RE = /\/api\/auth\/(sign-out|signout|logout)/i;
  var SIGNOUT_URL_RE = /\/sign-out|\/signout|\/logout|\/api\/auth\/sign/i;

  // ─── Inject CSS to force-hide elements ────────────────────────────────────
  var hideCSS = document.createElement('style');
  hideCSS.id = 'gn-proxy-hide';
  hideCSS.textContent = [
    // Announcement banner
    '[class*="announcement-bar"], [class*="announcementBar"], [id*="announcement-bar"]',
    // Sidebar items by text
    'nav a[href*="/pricing"], nav a[href*="/plans"]',
    'nav a[href*="/faq"], nav a[href*="/support"], nav a[href*="/discord"]',
    'nav a[href*="/affiliate"]',
    // Account section in sidebar
    '[data-sidebar="menu"] a[href*="/account"]',
    '[data-sidebar="menu"] a[href*="/settings"]',
    // Top-right user info (name + email in header area)
    'header [class*="avatar"], header [class*="user"], header [class*="profile"]'
  ].join(', ') + ' { display: none !important; }';
  document.head.appendChild(hideCSS);

  // ─── Hide sensitive elements (text-based + href-based) ─────────────────────
  var SENSITIVE_TEXTS = [
    'plans & pricing', 'pricing', 'faq', 'support', 'discord',
    'affiliate program', 'affiliate', 'logout', 'log out', 'sign out',
    'account settings', 'billing', 'subscription', 'upgrade',
    'manage account', 'view changelog', 'changelog', 'account'
  ];

  function hideSensitiveElements() {
    // 1. Hide blocked href links
    document.querySelectorAll('a[href]').forEach(function(a) {
      var href = (a.getAttribute('href') || '').toLowerCase();
      if (BLOCKED_RE.test(href)) {
        a.style.cssText = 'display:none !important';
      }
    });

    // 2. Hide sidebar links by text content
    document.querySelectorAll('a, button').forEach(function(el) {
      var text = (el.textContent || '').trim().toLowerCase();
      for (var i = 0; i < SENSITIVE_TEXTS.length; i++) {
        if (text === SENSITIVE_TEXTS[i]) {
          el.style.cssText = 'display:none !important';
          break;
        }
      }
    });

    // 3. Hide sidebar group headers: "Account", "Help", "Links"
    document.querySelectorAll('div, span, p, h3, h4, h5, h6, [class*="group"]').forEach(function(el) {
      var text = (el.textContent || '').trim();
      if (text === 'Account' || text === 'Help' || text === 'Links') {
        // Only hide if it's a small header-like element (not a large container)
        if (el.children.length <= 2 && text.length < 20) {
          el.style.cssText = 'display:none !important';
        }
      }
    });

    // 4. Hide top-right user info (email in header)
    document.querySelectorAll('header div, header span').forEach(function(el) {
      var t = (el.textContent || '').trim();
      if (t.indexOf('@') > -1 && t.length < 100) {
        el.style.cssText = 'visibility:hidden !important; height:0 !important; overflow:hidden !important';
      }
    });

    // 5. Hide "Free Plan" badge
    document.querySelectorAll('span, div').forEach(function(el) {
      var t = (el.textContent || '').trim();
      if (t === 'Free Plan' || t === 'free plan') {
        el.style.cssText = 'display:none !important';
      }
    });

    // 6. Block sidebar profile button from opening dropdown
    document.querySelectorAll('button[aria-haspopup="menu"], button[id^="base-ui-_r_"]').forEach(function(btn) {
      if (btn.closest('aside') || btn.closest('[class*="sidebar"]') || btn.closest('[data-slot="sidebar-menu"]') || btn.closest('li')) {
        btn.style.cssText = 'display:none !important';
      }
    });

    // 7. Close any open dropdowns with sensitive content
    document.querySelectorAll('[data-state="open"]').forEach(function(el) {
      var t = (el.textContent || '').trim();
      if (/Upgrade|Billing|Log out|Account|Settings|Sign out/i.test(t)) {
        el.style.cssText = 'display:none !important; visibility:hidden !important';
        el.setAttribute('data-state', 'closed');
      }
    });
  }

  // ─── URL Rewrite ──────────────────────────────────────────────────────────
  function rewriteUrl(url) {
    if (typeof url !== 'string') return url;
    if (url.startsWith('//') || url.startsWith('data:') || url.startsWith('blob:') || url.startsWith('javascript:') || url.startsWith('mailto:') || url.startsWith('#')) return url;
    if (url.startsWith('/_g/') || url.startsWith('/_next/') || url.startsWith('/api/') || url.startsWith('/__')) return url;
    if (url.startsWith('/site-login') || url.startsWith('/admin') || url.startsWith('/login') || url.startsWith('/public/')) return url;

    try {
      var parsed = new URL(url, location.href);
      if (parsed.hostname === location.hostname) return url;
      if (isStealthWriterHost(parsed.hostname)) {
        if (parsed.hostname === 'stealthwriter.ai') return parsed.pathname + parsed.search + parsed.hash;
        return '/_g/' + parsed.hostname + parsed.pathname + parsed.search + parsed.hash;
      }
      return '/_g/' + parsed.hostname + parsed.pathname + parsed.search + parsed.hash;
    } catch (e) {
      return url;
    }
  }

  // ─── Intercept fetch ──────────────────────────────────────────────────────
  var origFetch = window.fetch;
  window.fetch = function() {
    var url = typeof arguments[0] === 'string' ? arguments[0] : (arguments[0] && arguments[0].url ? arguments[0].url : '');
    if (SIGNOUT_RE.test(url)) {
      console.log('[PROXY] Blocked sign-out fetch:', url);
      return Promise.resolve(new Response(JSON.stringify({ success: true }), { status: 200, headers: { 'Content-Type': 'application/json' } }));
    }
    var args = Array.prototype.slice.call(arguments);
    if (typeof args[0] === 'string') {
      args[0] = rewriteUrl(args[0]);
    } else if (args[0] && args[0].url) {
      args[0] = new Request(rewriteUrl(args[0].url), args[0]);
    }
    return origFetch.apply(this, args).then(function(response) {
      if (response && response.status === 429) {
        return response.clone().json().then(function(data) {
          if (data && data.redirect) {
            window.location.href = data.redirect;
          } else if (data && data.reason) {
            window.location.href = '/limitreach?reason=' + data.reason + '&used=' + (data.used || '?') + '&limit=' + (data.limit || '?');
          }
          return response;
        }).catch(function() {
          window.location.href = '/limitreach?reason=daily';
          return response;
        });
      }
      return response;
    });
  };

  // ─── Intercept XHR ────────────────────────────────────────────────────────
  var origOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method, url) {
    if (typeof url === 'string' && SIGNOUT_RE.test(url)) {
      this._blockedSignout = true;
      return;
    }
    var args = Array.prototype.slice.call(arguments);
    if (typeof url === 'string') args[1] = rewriteUrl(url);
    return origOpen.apply(this, args);
  };
  var origSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function() {
    if (this._blockedSignout) {
      Object.defineProperty(this, 'readyState', { value: 4 });
      Object.defineProperty(this, 'status', { value: 200 });
      Object.defineProperty(this, 'responseText', { value: '{"success":true}' });
      if (this.onreadystatechange) this.onreadystatechange();
      if (this.onload) this.onload();
      return;
    }
    var self = this;
    var origOnReady = this.onreadystatechange;
    this.onreadystatechange = function() {
      if (self.readyState === 4 && self.status === 429) {
        try {
          var data = JSON.parse(self.responseText);
          window.location.href = data.redirect || '/limitreach?reason=' + (data.reason || 'daily') + '&used=' + (data.used || '?') + '&limit=' + (data.limit || '?');
        } catch(e) { window.location.href = '/limitreach?reason=daily'; }
      }
      if (origOnReady) origOnReady.apply(self, arguments);
    };
    return origSend.apply(this, arguments);
  };

  // ─── Intercept history ────────────────────────────────────────────────────
  var origPushState = history.pushState;
  history.pushState = function() {
    var args = Array.prototype.slice.call(arguments);
    if (typeof args[2] === 'string') args[2] = rewriteUrl(args[2]);
    return origPushState.apply(this, args);
  };
  var origReplaceState = history.replaceState;
  history.replaceState = function() {
    var args = Array.prototype.slice.call(arguments);
    if (typeof args[2] === 'string') args[2] = rewriteUrl(args[2]);
    return origReplaceState.apply(this, args);
  };

  // ─── Block window.location sign-out redirects ─────────────────────────────
  try {
    var origLocDesc = Object.getOwnPropertyDescriptor(window, 'location');
    if (origLocDesc && origLocDesc.set) {
      var origLocSet = origLocDesc.set;
      Object.defineProperty(window.location, 'href', {
        get: function() { return origLocDesc.get.call(window.location); },
        set: function(val) {
          if (SIGNOUT_URL_RE.test(val)) {
            console.log('[PROXY] Blocked redirect to sign-out:', val);
            return;
          }
          return origLocSet.call(window.location, val);
        }
      });
    }
  } catch(e) {}

  // ─── Intercept EventSource, sendBeacon, open, Image, createElement ────────
  if (window.EventSource) {
    var OrigES = window.EventSource;
    window.EventSource = function(url, cfg) { return new OrigES(rewriteUrl(url), cfg); };
    window.EventSource.prototype = OrigES.prototype;
  }
  if (navigator.sendBeacon) {
    var origBeacon = navigator.sendBeacon;
    navigator.sendBeacon = function(url, data) { return origBeacon.call(navigator, rewriteUrl(url), data); };
  }
  var origWindowOpen = window.open;
  window.open = function(url, target, features) {
    if (typeof url === 'string') url = rewriteUrl(url);
    return origWindowOpen.call(window, url, target, features);
  };
  var OrigImage = window.Image;
  window.Image = function() {
    var img = arguments.length > 0 ? new OrigImage(arguments[0], arguments[1]) : new OrigImage();
    var origSrcDesc = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, 'src');
    if (origSrcDesc && origSrcDesc.set) {
      var origSet = origSrcDesc.set;
      var origGet = origSrcDesc.get;
      Object.defineProperty(img, 'src', {
        get: function() { return origGet.call(img); },
        set: function(val) { return origSet.call(img, rewriteUrl(val)); }
      });
    }
    return img;
  };
  window.Image.prototype = OrigImage.prototype;
  var origCreateElement = document.createElement;
  document.createElement = function(tag) {
    var el = origCreateElement.call(document, tag);
    var tagLower = (tag || '').toLowerCase();
    if (tagLower === 'script' || tagLower === 'link' || tagLower === 'iframe') {
      var prop = tagLower === 'link' ? 'href' : 'src';
      var origDesc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, prop) ||
                    Object.getOwnPropertyDescriptor(HTMLScriptElement.prototype, prop) ||
                    Object.getOwnPropertyDescriptor(HTMLLinkElement.prototype, prop) ||
                    Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, prop);
      if (origDesc && origDesc.set) {
        var origSet = origDesc.set;
        var origGet = origDesc.get;
        Object.defineProperty(el, prop, {
          get: function() { return origGet.call(el); },
          set: function(val) { return origSet.call(el, rewriteUrl(val)); }
        });
      }
    }
    return el;
  };

  // ─── Blocked URL check ────────────────────────────────────────────────────
  function checkBlocked() {
    if (BLOCKED_RE.test(location.pathname)) {
      location.replace('/dashboard/humanizer');
    }
  }
  checkBlocked();
  window.addEventListener('popstate', checkBlocked);

  // ─── Run hiding with MutationObserver ─────────────────────────────────────
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', hideSensitiveElements);
  } else {
    hideSensitiveElements();
  }
  var observer = new MutationObserver(function() {
    setTimeout(hideSensitiveElements, 50);
  });
  observer.observe(document.body || document.documentElement, { childList: true, subtree: true });
  window.addEventListener('popstate', function() {
    setTimeout(hideSensitiveElements, 100);
  });

  // ─── Session countdown timer ──────────────────────────────────────────────
  var sessionTimerInterval = null;
  function startSessionTimer(expiresAt) {
    if (sessionTimerInterval) clearInterval(sessionTimerInterval);
    sessionTimerInterval = setInterval(function() {
      var remaining = Math.max(0, expiresAt - Date.now());
      var remMin = Math.floor(remaining / 60000);
      var remSec = Math.floor((remaining % 60000) / 1000);
      var el = document.getElementById('gn-proxy-timer');
      if (el) {
        el.style.color = remaining < 120000 ? '#ef4444' : remaining < 300000 ? '#f59e0b' : '#4ade80';
        el.textContent = remMin + ':' + (remSec < 10 ? '0' : '') + remSec;
      }
      if (remaining <= 0) {
        clearInterval(sessionTimerInterval);
        window.location.href = '/user-login?expired=1';
      }
    }, 1000);
  }

  // ─── Usage limits overlay ─────────────────────────────────────────────────
  function injectUsageOverlay(data) {
    if (!data || !data.logged_in) return;
    var existing = document.getElementById('gn-proxy-usage');
    if (existing) return;
    var limitsEnabled = data.limits_enabled !== false;
    var dailyColor = '#4ade80', monthlyColor = '#4ade80';
    var limitsHtml = '';
    if (limitsEnabled) {
      var pctDaily = data.daily_limit > 0 ? Math.round(data.daily / data.daily_limit * 100) : 0;
      var pctMonthly = data.monthly_limit > 0 ? Math.round(data.monthly / data.monthly_limit * 100) : 0;
      dailyColor = pctDaily >= 90 ? '#ef4444' : pctDaily >= 70 ? '#f59e0b' : '#4ade80';
      monthlyColor = pctMonthly >= 90 ? '#ef4444' : pctMonthly >= 70 ? '#f59e0b' : '#4ade80';
      limitsHtml =
        '<div style="display:flex;justify-content:space-between;margin-bottom:4px"><span style="font-size:11px;color:#94a3b8">Daily</span><span style="font-size:11px;font-weight:700;color:' + dailyColor + '">' + data.daily + ' / ' + data.daily_limit + '</span></div>' +
        '<div style="height:4px;background:#1e293b;border-radius:4px;margin-bottom:8px;overflow:hidden"><div style="height:100%;width:' + Math.min(pctDaily, 100) + '%;background:' + dailyColor + ';border-radius:4px"></div></div>' +
        '<div style="display:flex;justify-content:space-between;margin-bottom:4px"><span style="font-size:11px;color:#94a3b8">Monthly</span><span style="font-size:11px;font-weight:700;color:' + monthlyColor + '">' + data.monthly + ' / ' + data.monthly_limit + '</span></div>' +
        '<div style="height:4px;background:#1e293b;border-radius:4px;overflow:hidden"><div style="height:100%;width:' + Math.min(pctMonthly, 100) + '%;background:' + monthlyColor + ';border-radius:4px"></div></div>';
    }
    var sessionHtml = '';
    if (data.session_expires_at > 0) {
      var remaining = Math.max(0, data.session_expires_at - Date.now());
      var remMin = Math.floor(remaining / 60000);
      var remSec = Math.floor((remaining % 60000) / 1000);
      var timerColor = remaining < 120000 ? '#ef4444' : remaining < 300000 ? '#f59e0b' : '#4ade80';
      sessionHtml = '<div style="height:1px;background:rgba(255,255,255,.08);margin:10px 0"></div>' +
        '<div style="display:flex;justify-content:space-between;align-items:center">' +
        '<span style="font-size:11px;color:#94a3b8">Session</span>' +
        '<span id="gn-proxy-timer" style="font-size:11px;font-weight:700;color:' + timerColor + '">' + remMin + ':' + (remSec < 10 ? '0' : '') + remSec + '</span></div>';
    }
    var overlay = document.createElement('div');
    overlay.id = 'gn-proxy-usage';
    overlay.style.cssText = 'position:fixed;bottom:18px;left:18px;z-index:2147483647;pointer-events:none;font-family:Inter,Segoe UI,system-ui,sans-serif;max-width:min(90vw,300px)';
    overlay.innerHTML = '<div style="padding:12px 16px;border-radius:14px;background:linear-gradient(135deg,rgba(15,23,42,.95),rgba(30,41,59,.95));backdrop-filter:blur(12px);border:1px solid rgba(255,255,255,.1);box-shadow:0 8px 30px rgba(0,0,0,.4);color:#e2e8f0">' +
      '<div style="font-size:11px;font-weight:700;color:#a78bfa;margin-bottom:8px">' + (data.login || data.name) + '</div>' +
      limitsHtml +
      sessionHtml +
      '</div>';
    document.body.appendChild(overlay);
    if (data.session_expires_at > 0) startSessionTimer(data.session_expires_at);
  }

  // ─── Fetch and cache usage data ───────────────────────────────────────────
  var usageData = null;
  function fetchUsage() {
    fetch('/user/usage').then(function(r) { return r.json(); }).then(function(d) {
      if (d && d.logged_in) {
        usageData = d;
        injectUsageOverlay(d);
      }
    }).catch(function() {});
  }
  fetchUsage();

  // Re-inject overlay if removed (SPA navigation)
  setInterval(function() {
    if (usageData && !document.getElementById('gn-proxy-usage')) {
      injectUsageOverlay(usageData);
    }
    hideSensitiveElements();
  }, 500);

  // ─── Keep-alive ping every 2 minutes (prevent session timeout) ─────────
  setInterval(function() {
    fetch('/user/ping').then(function(r) { return r.json(); }).then(function(d) {
      if (d && d.ok) {
        // Refresh usage data after ping
        fetch('/user/usage').then(function(r) { return r.json(); }).then(function(d2) {
          if (d2 && d2.logged_in) {
            usageData = d2;
            // Remove old overlay and re-inject with fresh timer
            var old = document.getElementById('gn-proxy-usage');
            if (old) old.remove();
            injectUsageOverlay(d2);
          }
        }).catch(function() {});
      }
    }).catch(function() {});
  }, 120000); // 2 minutes

})();
