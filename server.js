import express from 'express';
import { createServer } from 'http';
import { WebSocketServer, WebSocket } from 'ws';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import https from 'https';
import http from 'http';
import { URL } from 'url';
import { createGunzip, createBrotliDecompress, createInflate } from 'zlib';
import { HttpsProxyAgent } from 'https-proxy-agent';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const server = createServer(app);
const PORT = process.env.PORT || 3000;

const TARGET_HOST = 'stealthwriter.ai';
const TARGET_BASE = `https://${TARGET_HOST}`;
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const PROXY_DOMAINS = [
  'stealthwriter.ai', 'www.stealthwriter.ai', 'api.stealthwriter.ai',
  'app.stealthwriter.ai', 'cdn.stealthwriter.ai', 'assets.stealthwriter.ai',
  'auth.stealthwriter.ai', 'static.stealthwriter.ai',
  'fonts.googleapis.com', 'fonts.gstatic.com', 'fonts.typekit.net',
  'www.googletagmanager.com', 'www.google-analytics.com', 'analytics.google.com',
  'www.google.com', 'ad.doubleclick.net', 'googleads.g.doubleclick.net',
  'stats.g.doubleclick.net', 'pagead2.googlesyndication.com',
  'www.googleadservices.com', 'syndication.google.com',
  'app.launchdarkly.com', 'events.launchdarkly.com',
  'js.stripe.com', 'm.stripe.network',
  'intercom.io', 'intercomcdn.com', 'widget.intercom.io',
  'sentry.io', 'browser.sentry-cdn.com',
  'vercel.com', 'vercel.app',
  'blob.core.windows.net', 'supabase.co',
];

const COOKIE_BLOCKLIST = ['_ga', '_gid', '_gat'];

const AUTH_COOKIE_NAMES = [
  'session', 'token', 'auth', '_csrf', 'XSRF-TOKEN',
  'cf_clearance', '__cf_bm', 'cf_chl_',
  'stealth', 'sw_session', 'jwt', 'sb-access-token', 'sb-refresh-token',
];

const CRED_PATH = path.join(__dirname, 'credentials.json');
const USAGE_PATH = path.join(__dirname, 'usage.json');

function loadCredentials() {
  try {
    if (fs.existsSync(CRED_PATH)) return JSON.parse(fs.readFileSync(CRED_PATH, 'utf8'));
  } catch (e) { console.error('[CRED] Load error:', e.message); }
  return { user_agent: UA, cookies: [], blocked_paths: '', admin_password: 'Pak@2026', proxy_password: '03440438184', last_login: 'Never', watermark_enabled: true, watermark_text: 'Created By OneClick Tools', proxy_enabled: true };
}

// ─── aMember Config ─────────────────────────────────────────────────────────
function getAmemberConfig() {
  const cred = loadCredentials();
  const amember = cred.amember || {};
  return {
    enabled: amember.enabled !== false,
    limits_enabled: amember.limits_enabled !== false,  // NEW: toggle limits on/off
    url: amember.url || 'app.smservicestools.pk',
    api_key: amember.api_key || 'HBPewSJIHkY58kE9l1qs',
    default_daily: amember.default_daily || 30,
    default_monthly: amember.default_monthly || 1000,
    session_timeout: amember.session_timeout != null ? amember.session_timeout : 5,
    product_limits: amember.product_limits || { "65": { "name": "St api", "daily": 30, "monthly": 1000 } }
  };
}

// ─── Usage Tracking ─────────────────────────────────────────────────────────
function loadUsage() {
  try {
    if (fs.existsSync(USAGE_PATH)) return JSON.parse(fs.readFileSync(USAGE_PATH, 'utf8'));
  } catch (e) { console.error('[USAGE] Load error:', e.message); }
  return {};
}

function saveUsage(data) {
  try { fs.writeFileSync(USAGE_PATH, JSON.stringify(data, null, 2)); return true; }
  catch (e) { console.error('[USAGE] Save error:', e.message); return false; }
}

function getToday() { return new Date().toISOString().slice(0, 10); }
function getMonth() { return new Date().toISOString().slice(0, 7); }

function getUserUsage(userId) {
  const usage = loadUsage();
  if (!usage[userId]) {
    usage[userId] = { daily: 0, monthly: 0, daily_date: getToday(), monthly_date: getMonth(), product_id: null };
  }
  const u = usage[userId];
  if (u.daily_date !== getToday()) { u.daily = 0; u.daily_date = getToday(); }
  if (u.monthly_date !== getMonth()) { u.monthly = 0; u.monthly_date = getMonth(); }
  return u;
}

function trackUsage(userId, productId) {
  const usage = loadUsage();
  const u = getUserUsage(userId);
  u.daily += 1;
  u.monthly += 1;
  u.product_id = productId;
  usage[userId] = u;
  saveUsage(usage);
}

function checkLimit(userId, amemberConfig) {
  const u = getUserUsage(userId);
  if (!u.product_id) return { allowed: true, daily: 0, monthly: 0 };
  const dailyLimit = amemberConfig.default_daily || 30;
  const monthlyLimit = amemberConfig.default_monthly || 1000;
  if (u.daily >= dailyLimit) return { allowed: false, reason: 'daily', daily: u.daily, dailyLimit, monthly: u.monthly, monthlyLimit };
  if (u.monthly >= monthlyLimit) return { allowed: false, reason: 'monthly', daily: u.daily, dailyLimit, monthly: u.monthly, monthlyLimit };
  return { allowed: true, daily: u.daily, dailyLimit, monthly: u.monthly, monthlyLimit };
}

// ─── aMember Auth ───────────────────────────────────────────────────────────
function amemberCheckAccess(login, pass) {
  return new Promise((resolve) => {
    const amember = getAmemberConfig();
    if (!amember.enabled || !amember.url || !amember.api_key) {
      return resolve({ ok: false, msg: 'aMember not configured' });
    }
    const baseUrl = amember.url.startsWith('http') ? amember.url : `https://${amember.url}`;
    const apiUrl = `${baseUrl}/api/check-access/by-login-pass?_key=${encodeURIComponent(amember.api_key)}&login=${encodeURIComponent(login)}&pass=${encodeURIComponent(pass)}`;
    console.log(`[AMEMBER] Checking access for: ${login} → ${baseUrl}`);
    https.get(apiUrl, { rejectUnauthorized: false }, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        console.log(`[AMEMBER] Raw response: ${data.substring(0, 200)}`);
        try {
          const json = JSON.parse(data);
          console.log(`[AMEMBER] Response: ok=${json.ok}, subscriptions=${JSON.stringify(json.subscriptions || {})}`);
          resolve(json);
        } catch (e) {
          console.error('[AMEMBER] Parse error:', e.message, 'Raw:', data.substring(0, 100));
          resolve({ ok: false, msg: 'Invalid response from aMember' });
        }
      });
    }).on('error', (e) => {
      console.error('[AMEMBER] Network error:', e.message);
      resolve({ ok: false, msg: 'Network error connecting to aMember' });
    });
  });
}

function saveCredentials(data) {
  try { fs.writeFileSync(CRED_PATH, JSON.stringify(data, null, 2)); return true; }
  catch (e) { console.error('[CRED] Save error:', e.message); return false; }
}

function getSettings() {
  const cred = loadCredentials();
  return {
    user_agent: cred.user_agent || UA,
    cookies: Array.isArray(cred.cookies) ? cred.cookies : [],
    blocked_paths: cred.blocked_paths || '',
    admin_password: cred.admin_password || 'Pak@2026',
    site_password: cred.site_password || '123456',
    site_password_enabled: cred.site_password_enabled === true,
    last_login: cred.last_login || 'Never',
    watermark_enabled: cred.watermark_enabled !== false,
    watermark_text: cred.watermark_text || 'Created By OneClick Tools',
  };
}

function parseCookiesFromArray(arr) {
  const cookies = {};
  if (!Array.isArray(arr)) return cookies;
  arr.forEach(c => { if (c && c.name) cookies[c.name] = c.value; });
  return cookies;
}

function buildCookieHeader(injectedMap, clientRaw = '') {
  const merged = {};
  const hasInjected = Object.keys(injectedMap).length > 0;
  if (clientRaw) {
    clientRaw.split(';').forEach(c => {
      const [k, ...v] = c.trim().split('=');
      if (!k) return;
      const key = k.trim();
      if (hasInjected && isAuthCookie(key)) return;
      merged[key] = v.join('=').trim();
    });
  }
  Object.assign(merged, injectedMap);
  return Object.entries(merged)
    .filter(([k, v]) => k && v && !COOKIE_BLOCKLIST.includes(k) && !k.startsWith('_ga_'))
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}

function isAuthCookie(name) {
  const lower = name.toLowerCase();
  return AUTH_COOKIE_NAMES.some(n => lower.includes(n));
}

function getInjectedCookies() {
  return parseCookiesFromArray(getSettings().cookies);
}

function hasActiveSession() {
  const injected = getInjectedCookies();
  const keys = Object.keys(injected);
  return keys.length > 0;
}

function getProxyAgent() {
  const cred = loadCredentials();
  if (cred.proxy_enabled === false) return null;
  const px = cred.proxy;
  if (!px || !px.host || !px.port) return null;
  const proxyUrl = `http://${px.username ? px.username + ':' + px.password + '@' : ''}${px.host}:${px.port}`;
  console.log(`[PROXY] Using external proxy: ${px.host}:${px.port}`);
  return new HttpsProxyAgent(proxyUrl);
}

function parseProxyString(str) {
  if (!str || !str.trim()) return null;
  str = str.trim();
  const atIdx = str.lastIndexOf('@');
  if (atIdx === -1) return null;
  const auth = str.slice(0, atIdx);
  const hostPort = str.slice(atIdx + 1);
  const colonIdx = hostPort.lastIndexOf(':');
  if (colonIdx === -1) return null;
  const user = auth.includes(':') ? auth.split(':')[0] : '';
  const pass = auth.includes(':') ? auth.split(':').slice(1).join(':') : '';
  const host = hostPort.slice(0, colonIdx);
  const port = parseInt(hostPort.slice(colonIdx + 1), 10);
  if (!host || !port) return null;
  return { host, port, username: user, password: pass };
}

function injectAfterHead(html, snippet) {
  if (!snippet) return html;
  if (/<head[^>]*>/i.test(html)) return html.replace(/<head[^>]*>/i, '$&' + snippet);
  return snippet + html;
}

function buildWatermark(settings, hasSession) {
  if (!settings.watermark_enabled) return '';
  const text = settings.watermark_text || 'Created By OneClick Tools';
  const dotClass = hasSession ? 'gn-dot-on' : 'gn-dot-off';
  const accLabel = hasSession ? 'ACC ON' : 'NO ACC';
  const accColor = hasSession ? '#bfdbfe' : '#fca5a5';
  const detail = hasSession ? 'StealthWriter session active' : 'Auth missing — paste cookies in admin';
  return `<style>#gn-proxy-watermark{position:fixed;bottom:18px;right:18px;z-index:2147483646;pointer-events:none;user-select:none;font-family:Inter,Segoe UI,system-ui,sans-serif;max-width:min(92vw,380px)}#gn-proxy-watermark .gn-wm-card{padding:11px 16px;border-radius:16px;background:linear-gradient(135deg,rgba(37,99,235,.94),rgba(14,165,233,.94));backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);border:1px solid rgba(255,255,255,.22);box-shadow:0 10px 40px rgba(0,0,0,.28),inset 0 1px 0 rgba(255,255,255,.15);color:#fff}#gn-proxy-watermark .gn-wm-brand{font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;opacity:.92;display:flex;align-items:center;gap:8px;margin-bottom:6px}#gn-proxy-watermark .gn-wm-dot{width:7px;height:7px;border-radius:50%;flex-shrink:0}#gn-proxy-watermark .gn-dot-on{background:#4ade80;box-shadow:0 0 10px rgba(74,222,128,.85);animation:gnPulse 2.2s ease-in-out infinite}#gn-proxy-watermark .gn-dot-off{background:#f87171;box-shadow:0 0 10px rgba(248,113,113,.85)}#gn-proxy-watermark .gn-wm-acc{font-size:12px;font-weight:700;color:${accColor};margin-bottom:3px}#gn-proxy-watermark .gn-wm-detail{font-size:11px;line-height:1.35;opacity:.95;word-break:break-word}@keyframes gnPulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.45;transform:scale(.85)}}</style><div id="gn-proxy-watermark"><div class="gn-wm-card"><div class="gn-wm-brand"><span class="gn-wm-dot ${dotClass}"></span><span>${text}</span></div><div class="gn-wm-acc">${accLabel}</div><div class="gn-wm-detail">${detail}</div></div></div>`;
}

function rewriteAllDomains(body, proxyDomain) {
  body = body.replace(/https:\/\/stealthwriter\.ai/gi, '');
  body = body.replace(/https:\/\/www\.stealthwriter\.ai/gi, '/_g/www.stealthwriter.ai');
  body = body.replace(/https:\/\/api\.stealthwriter\.ai/gi, '/_g/api.stealthwriter.ai');
  body = body.replace(/https:\/\/app\.stealthwriter\.ai/gi, '/_g/app.stealthwriter.ai');
  body = body.replace(/https:\/\/cdn\.stealthwriter\.ai/gi, '/_g/cdn.stealthwriter.ai');
  body = body.replace(/https:\/\/assets\.stealthwriter\.ai/gi, '/_g/assets.stealthwriter.ai');
  body = body.replace(/https:\/\/auth\.stealthwriter\.ai/gi, '/_g/auth.stealthwriter.ai');
  body = body.replace(/https:\/\/static\.stealthwriter\.ai/gi, '/_g/static.stealthwriter.ai');
  body = body.replace(/https:\/\/app\.launchdarkly\.com/gi, '/_g/app.launchdarkly.com');
  body = body.replace(/https:\/\/events\.launchdarkly\.com/gi, '/_g/events.launchdarkly.com');
  body = body.replace(/https:\/\/fonts\.googleapis\.com/gi, '/_g/fonts.googleapis.com');
  body = body.replace(/https:\/\/fonts\.gstatic\.com/gi, '/_g/fonts.gstatic.com');
  body = body.replace(/https:\/\/fonts\.typekit\.net/gi, '/_g/fonts.typekit.net');
  body = body.replace(/https:\/\/www\.googletagmanager\.com/gi, '/_g/www.googletagmanager.com');
  body = body.replace(/https:\/\/www\.google-analytics\.com/gi, '/_g/www.google-analytics.com');
  body = body.replace(/https:\/\/analytics\.google\.com/gi, '/_g/analytics.google.com');
  body = body.replace(/https:\/\/www\.google\.com/gi, '/_g/www.google.com');
  body = body.replace(/https:\/\/ad\.doubleclick\.net/gi, '/_g/ad.doubleclick.net');
  body = body.replace(/https:\/\/googleads\.g\.doubleclick\.net/gi, '/_g/googleads.g.doubleclick.net');
  body = body.replace(/https:\/\/stats\.g\.doubleclick\.net/gi, '/_g/stats.g.doubleclick.net');
  body = body.replace(/https:\/\/pagead2\.googlesyndication\.com/gi, '/_g/pagead2.googlesyndication.com');
  body = body.replace(/https:\/\/www\.googleadservices\.com/gi, '/_g/www.googleadservices.com');
  body = body.replace(/https:\/\/syndication\.google\.com/gi, '/_g/syndication.google.com');
  body = body.replace(/https:\/\/js\.stripe\.com/gi, '/_g/js.stripe.com');
  body = body.replace(/https:\/\/m\.stripe\.network/gi, '/_g/m.stripe.network');
  body = body.replace(/https:\/\/intercom\.io/gi, '/_g/intercom.io');
  body = body.replace(/https:\/\/intercomcdn\.com/gi, '/_g/intercomcdn.com');
  body = body.replace(/https:\/\/widget\.intercom\.io/gi, '/_g/widget.intercom.io');
  body = body.replace(/https:\/\/sentry\.io/gi, '/_g/sentry.io');
  body = body.replace(/https:\/\/browser\.sentry-cdn\.com/gi, '/_g/browser.sentry-cdn.com');
  body = body.replace(/https:\/\/vercel\.com/gi, '/_g/vercel.com');
  body = body.replace(/https:\/\/blob\.core\.windows\.net/gi, '/_g/blob.core.windows.net');
  body = body.replace(/https:\/\/[a-z0-9-]+\.supabase\.co/gi, (m) => '/_g/' + m.replace('https://', ''));
  return body;
}

function proxyRequest(req, res, targetUrl, upstreamHost) {
  const url = new URL(targetUrl);
  const settings = getSettings();
  const injected = getInjectedCookies();
  const clientCookies = req.headers.cookie || '';
  const combinedCookies = buildCookieHeader(injected, clientCookies);
  const proxyDomain = req.headers.host || 'localhost';
  const isApi = url.pathname.startsWith('/api/') || url.pathname.includes('/graphql') || url.pathname.includes('/rest/') || url.pathname.includes('/v1/') || url.pathname.includes('/v2/') || (req.headers['content-type'] || '').includes('application/json') || (req.headers.accept || '').includes('application/json');

  console.log(`[PROXY] ${req.method} ${url.pathname}${url.search ? '?' + url.search.slice(1) : ''} → ${isApi ? 'API' : 'PAGE'}`);

  const headers = {};
  const skipHeaders = ['host', 'connection', 'accept-encoding', 'content-length', 'cookie', 'expect', 'origin', 'x-forwarded-for', 'x-real-ip', 'x-forwarded-host', 'x-forwarded-proto'];
  for (const [key, val] of Object.entries(req.headers)) {
    if (!skipHeaders.includes(key.toLowerCase())) headers[key] = val;
  }

  headers['host'] = url.host;
  headers['user-agent'] = settings.user_agent || UA;
  headers['referer'] = `https://${TARGET_HOST}/`;
  headers['origin'] = `https://${TARGET_HOST}`;
  headers['accept-language'] = 'en-US,en;q=0.9';
  headers['accept-encoding'] = 'gzip, deflate, br';
  if (isApi) {
    headers['sec-fetch-dest'] = 'empty';
    headers['sec-fetch-mode'] = 'cors';
  } else {
    headers['sec-fetch-dest'] = 'document';
    headers['sec-fetch-mode'] = 'navigate';
    headers['sec-fetch-site'] = 'same-origin';
    headers['sec-fetch-user'] = '?1';
  }
  headers['sec-ch-ua'] = '"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"';
  headers['sec-ch-ua-mobile'] = '?0';
  headers['sec-ch-ua-platform'] = '"Windows"';
  headers['upgrade-insecure-requests'] = '1';
  if (combinedCookies) headers['cookie'] = combinedCookies;

  const maxRedirects = 5;
  let redirectCount = 0;

  function doFetch(fetchUrl) {
    const fetchUrlObj = new URL(fetchUrl);
    const isHttps = fetchUrlObj.protocol === 'https:';
    const mod = isHttps ? https : http;

    const isTargetDomain = /stealthwriter\.ai$/i.test(fetchUrlObj.hostname);
    const useProxy = isHttps && isTargetDomain;
    const agent = useProxy ? getProxyAgent() : null;

    if (useProxy) console.log(`[PROXY] → External proxy: ${fetchUrlObj.hostname}`);

    const opts = {
      hostname: fetchUrlObj.hostname,
      port: fetchUrlObj.port || (isHttps ? 443 : 80),
      path: fetchUrlObj.pathname + fetchUrlObj.search,
      method: req.method,
      headers,
      rejectUnauthorized: false,
      ...(agent ? { agent } : {}),
    };

    const proxyReq = mod.request(opts, (proxyRes) => {
      if ([301, 302, 303, 307, 308].includes(proxyRes.statusCode) && proxyRes.headers.location && redirectCount < maxRedirects) {
        redirectCount++;
        let loc = proxyRes.headers.location;
        if (!loc.startsWith('http')) loc = `https://${fetchUrlObj.host}${loc}`;
        const locUrl = new URL(loc);
        headers['host'] = locUrl.host;
        console.log(`[PROXY] Redirect ${proxyRes.statusCode} → ${loc}`);
        return doFetch(loc);
      }

      const outHeaders = {};
      const skipRespHeaders = ['content-encoding', 'transfer-encoding', 'connection', 'content-security-policy', 'content-security-policy-report-only', 'x-frame-options', 'permissions-policy', 'cache-control', 'expires', 'pragma', 'age', 'etag', 'last-modified', 'access-control-allow-origin', 'access-control-allow-methods', 'access-control-allow-headers', 'access-control-allow-credentials'];
      for (const [k, v] of Object.entries(proxyRes.headers)) {
        if (!skipRespHeaders.includes(k.toLowerCase())) {
          if (k.toLowerCase() === 'location') {
            let loc = v;
            for (const domain of PROXY_DOMAINS) {
              const regex = new RegExp(`https?://${domain.replace(/\./g, '\\.')}`, 'gi');
              if (regex.test(loc)) { loc = loc.replace(regex, `/_g/${domain}`); break; }
            }
            outHeaders[k] = loc;
          } else if (k.toLowerCase() === 'set-cookie') {
            const arr = Array.isArray(v) ? v : [v];
            outHeaders[k] = arr.map(c => {
              c = c.replace(/Domain=[^;]+/gi, `Domain=${proxyDomain}`);
              c = c.replace(/; SameSite=\w+/gi, '; SameSite=Lax');
              return c;
            });
          } else {
            outHeaders[k] = v;
          }
        }
      }

      outHeaders['access-control-allow-origin'] = req.headers.origin || '*';
      outHeaders['access-control-allow-credentials'] = 'true';
      outHeaders['access-control-allow-methods'] = 'GET, POST, PUT, DELETE, OPTIONS, PATCH';
      outHeaders['access-control-allow-headers'] = '*';

      const ct = proxyRes.headers['content-type'] || '';
      const pathname = url.pathname;
      const isJs = ct.includes('javascript') || pathname.endsWith('.js');
      const isApiResponse = isApi || ct.includes('application/json') || ct.includes('graphql');

      console.log(`[PROXY] ← ${proxyRes.statusCode} ${ct.slice(0, 40)} for ${pathname}`);

      function handleResponseBody(body) {
        if (Buffer.isBuffer(body)) body = body.toString('utf8');
        if (isJs && !isApiResponse) {
          body = rewriteAllDomains(body, proxyDomain);
        }
        delete outHeaders['content-length'];
        delete outHeaders['content-encoding'];
        res.writeHead(proxyRes.statusCode, outHeaders);
        res.end(body);
      }

      const encoding = (proxyRes.headers['content-encoding'] || '').toLowerCase();
      const needsDecode = encoding === 'gzip' || encoding === 'br' || encoding === 'deflate';

      if (ct.includes('text/html')) {
        let chunks = [];
        proxyRes.on('data', chunk => chunks.push(chunk));
        proxyRes.on('end', () => {
          let buf = Buffer.concat(chunks);
          function decodeAndRewrite(decoded) {
            let body = decoded.toString('utf8');
            const resolvedHost = upstreamHost || url.hostname;
            body = rewriteHtml(body, proxyDomain, injected, settings, resolvedHost);
            handleResponseBody(body);
          }
          if (needsDecode) {
            const decoder = encoding === 'gzip' ? createGunzip() : encoding === 'br' ? createBrotliDecompress() : createInflate();
            let decodedChunks = [];
            decoder.on('data', c => decodedChunks.push(c));
            decoder.on('end', () => decodeAndRewrite(Buffer.concat(decodedChunks)));
            decoder.on('error', () => decodeAndRewrite(buf));
            decoder.end(buf);
          } else {
            decodeAndRewrite(buf);
          }
        });
      } else if (needsDecode) {
        let chunks = [];
        proxyRes.on('data', chunk => chunks.push(chunk));
        proxyRes.on('end', () => {
          let buf = Buffer.concat(chunks);
          const decoder = encoding === 'gzip' ? createGunzip() : encoding === 'br' ? createBrotliDecompress() : createInflate();
          let decodedChunks = [];
          decoder.on('data', c => decodedChunks.push(c));
          decoder.on('end', () => handleResponseBody(Buffer.concat(decodedChunks)));
          decoder.on('error', () => handleResponseBody(buf));
          decoder.end(buf);
        });
      } else {
        res.writeHead(proxyRes.statusCode, outHeaders);
        proxyRes.pipe(res);
      }
    });

    proxyReq.on('error', (e) => {
      console.error('[PROXY ERR]', e.message, url.pathname);
      res.writeHead(502, { 'Content-Type': 'text/html' });
      res.end('<h1>502 Proxy Error</h1><p>Unable to reach StealthWriter.</p>');
    });

    if (['POST', 'PUT', 'PATCH'].includes(req.method) && req.rawBody && req.rawBody.length > 0) {
      proxyReq.write(req.rawBody);
      proxyReq.end();
    } else {
      proxyReq.end();
    }
  }

  doFetch(targetUrl);
}

function isVercelChallenge(html) {
  if (!html) return false;
  const lower = html.toLowerCase();
  return lower.includes('vercel security checkpoint') ||
    lower.includes('checking your browser') ||
    lower.includes('one moment') ||
    (lower.includes('security') && lower.includes('checkpoint'));
}

function rewriteHtml(html, proxyDomain, injected, settings, upstreamHost) {
  const hasSession = hasActiveSession();
  const watermark = buildWatermark(settings, hasSession);
  const isChallenge = isVercelChallenge(html);

  if (isChallenge) {
    console.log('[CHALLENGE] Vercel security checkpoint detected — minimal rewrite');
    html = html.replace(/https:\/\/stealthwriter\.ai/gi, `https://${proxyDomain}`);
    html = html.replace(/https:\/\/www\.stealthwriter\.ai/gi, `https://${proxyDomain}`);
    html = html.replace(/https:\/\/fonts\.googleapis\.com/gi, '/_g/fonts.googleapis.com');
    html = html.replace(/https:\/\/fonts\.gstatic\.com/gi, '/_g/fonts.gstatic.com');
    return html;
  }

  const helperJs = (() => { try { return fs.readFileSync(path.join(__dirname, 'public', 'proxy-helper.js'), 'utf8'); } catch (e) { return ''; } })();
  const boot = `<script>window.__PROXY_HOST=${JSON.stringify(proxyDomain)};window.__JN_HAS_SESSION=${hasSession};</script>`;
  const inject = boot + '<script>' + helperJs + '</script>';

  html = injectAfterHead(html, inject);

  html = rewriteAllDomains(html, proxyDomain);

  html = html.replace(/<base\s+href="[^"]*"\s*\/?>/gi, '');

  if (watermark) {
    const pos = html.lastIndexOf('</body>');
    if (pos !== -1) html = html.substring(0, pos) + watermark + html.substring(pos);
  }

  return html;
}

function proxySSE(req, res, targetUrl) {
  const urlObj = new URL(targetUrl);
  const settings = getSettings();
  const injected = getInjectedCookies();
  const combinedCookies = buildCookieHeader(injected, req.headers.cookie || '');

  const headers = {};
  for (const [key, val] of Object.entries(req.headers)) {
    if (!['host', 'connection', 'accept-encoding', 'content-length', 'cookie'].includes(key.toLowerCase())) headers[key] = val;
  }
  headers['host'] = urlObj.host;
  headers['user-agent'] = settings.user_agent || UA;
  headers['accept'] = 'text/event-stream';
  if (combinedCookies) headers['cookie'] = combinedCookies;

  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    'X-Accel-Buffering': 'no',
    'Connection': 'keep-alive',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Credentials': 'true',
  });

  const mod = urlObj.protocol === 'https:' ? https : http;
  const useProxy = /stealthwriter\.ai$/i.test(urlObj.hostname);
  const agent = useProxy ? getProxyAgent() : null;
  const proxyReq = mod.request({
    hostname: urlObj.hostname,
    port: urlObj.port || 443,
    path: urlObj.pathname + urlObj.search,
    method: req.method,
    headers,
    rejectUnauthorized: false,
    ...(agent ? { agent } : {}),
  }, (proxyRes) => {
    proxyRes.on('data', (chunk) => res.write(chunk));
    proxyRes.on('end', () => res.end());
  });

  proxyReq.on('error', () => res.end());
  proxyReq.end();
}

function setupWebSocketProxy(wss) {
  wss.on('connection', (clientWs, req) => {
    const reqUrl = new URL(req.url, `http://${req.headers.host}`);
    let reqPath = reqUrl.pathname;
    const reqQuery = reqUrl.search;

    const gMatch = reqPath.match(/^\/_g\/([a-z0-9.-]+\.[a-z]{2,})(\/.*)?$/i);
    if (!gMatch) { clientWs.close(); return; }

    const upstreamHost = gMatch[1];
    const upstreamPath = (gMatch[2] || '/') + reqQuery;

    const settings = getSettings();
    const injected = getInjectedCookies();
    const cookieStr = Object.entries(injected).filter(([k, v]) => k && v).map(([k, v]) => `${k}=${v}`).join('; ');

    const isTarget = /stealthwriter\.ai$/i.test(upstreamHost);
    const agent = isTarget ? getProxyAgent() : null;

    const upstreamWs = new WebSocket(`wss://${upstreamHost}${upstreamPath}`, {
      headers: { 'Cookie': cookieStr, 'Origin': `https://${TARGET_HOST}`, 'User-Agent': settings.user_agent || UA },
      rejectUnauthorized: false,
      ...(agent ? { agent } : {}),
    });

    upstreamWs.on('open', () => {
      clientWs.on('message', (data) => { if (upstreamWs.readyState === WebSocket.OPEN) upstreamWs.send(data); });
      upstreamWs.on('message', (data) => { if (clientWs.readyState === WebSocket.OPEN) clientWs.send(data); });
    });

    upstreamWs.on('error', () => { if (clientWs.readyState === WebSocket.OPEN) clientWs.close(); });
    clientWs.on('error', () => { if (upstreamWs.readyState === WebSocket.OPEN) upstreamWs.close(); });
    upstreamWs.on('close', () => { if (clientWs.readyState === WebSocket.OPEN) clientWs.close(); });
    clientWs.on('close', () => { if (upstreamWs.readyState === WebSocket.OPEN) upstreamWs.close(); });
  });
}

// ─── Middleware ─────────────────────────────────────────────────────────────

app.use((req, res, next) => {
  if (['POST', 'PUT', 'PATCH'].includes(req.method)) {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => {
      req.rawBody = Buffer.concat(chunks);
      next();
    });
    req.on('error', () => next());
  } else {
    next();
  }
});

app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', req.headers.origin || '*');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS, PATCH');
  res.header('Access-Control-Allow-Headers', '*');
  res.header('Access-Control-Allow-Credentials', 'true');
  if (req.method === 'OPTIONS') return res.status(204).end();
  next();
});

function parseSiteCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;
  cookieHeader.split(';').forEach(c => {
    const [k, ...v] = c.trim().split('=');
    if (k) cookies[k.trim()] = v.join('=').trim();
  });
  return cookies;
}

function sitePasswordCheck(req, res, next) {
  const settings = getSettings();
  if (!settings.site_password_enabled) return next();
  const cookies = parseSiteCookies(req.headers.cookie || '');
  if (cookies.site_auth === '1') return next();
  const p = req.path.toLowerCase();
  if (p === '/site-login' || p === '/__site_check') return next();
  if (p.startsWith('/admin') || p.startsWith('/login')) return next();
  if (p === '/proxy/verify') return next();
  if (p.startsWith('/public/')) return next();
  if (p.startsWith('/_g/')) return next();
  if (p.startsWith('/_next/')) return next();
  const accept = req.headers.accept || '';
  const ct = req.headers['content-type'] || '';
  if (accept.includes('application/json') || ct.includes('application/json')) return next();
  if (accept.includes('text/event-stream')) return next();
  if (p.startsWith('/api/')) return next();
  const ext = path.extname(p);
  if (['.js','.css','.png','.jpg','.jpeg','.gif','.svg','.ico','.woff','.woff2','.ttf','.eot','.map','.webp','.avif','.json'].includes(ext)) return next();
  if (req.headers.upgrade === 'websocket') return next();
  return res.redirect('/site-login');
}
app.use(sitePasswordCheck);

// ─── aMember Auth Middleware ────────────────────────────────────────────────
function amemberAuthCheck(req, res, next) {
  const amember = getAmemberConfig();
  if (!amember.enabled) return next();
  
  const cookies = parseSiteCookies(req.headers.cookie || '');
  const p = req.path.toLowerCase();
  
  // ALLOW these paths WITHOUT auth (ALWAYS)
  if (p === '/user-login' || p === '/user-logout') return next();
  if (p.startsWith('/admin') || p === '/login') return next();
  if (p === '/proxy/verify') return next();
  if (p.startsWith('/public/')) return next();
  if (p === '/__site_check') return next();
  if (p === '/__update_cookies' || p === '/cookie-check') return next();
  
  // ALLOW static files (JS, CSS, images)
  const ext = path.extname(p);
  if (['.js','.css','.png','.jpg','.jpeg','.gif','.svg','.ico','.woff','.woff2','.ttf','.eot','.map','.webp','.avif','.json','.txt','.xml','.ico'].includes(ext)) return next();
  
  // ALLOW Next.js static files
  if (p.startsWith('/_next/')) return next();
  
  // ALLOW external domain proxy paths
  if (p.startsWith('/_g/')) return next();
  
  // ALLOW WebSocket
  if (req.headers.upgrade === 'websocket') return next();
  
  // ALLOW OPTIONS requests (CORS preflight)
  if (req.method === 'OPTIONS') return next();
  
  // Check user session cookie
  if (!cookies.user_session) {
    console.log(`[AMEMBER-AUTH] No session → redirect /user-login | Path: ${p}`);
    return res.redirect('/user-login');
  }
  
  // Verify session is valid JSON
  try {
    const session = JSON.parse(decodeURIComponent(cookies.user_session));
    if (!session.login || !session.product_id) {
      console.log(`[AMEMBER-AUTH] Invalid session data → redirect /user-login`);
      res.setHeader('Set-Cookie', 'user_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax');
      return res.redirect('/user-login');
    }
    // Session valid - attach to request
    req.userSession = session;
  } catch (e) {
    console.log(`[AMEMBER-AUTH] Session parse error → redirect /user-login`);
    res.setHeader('Set-Cookie', 'user_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax');
    return res.redirect('/user-login');
  }
  
  next();
}
app.use(amemberAuthCheck);

// ─── Session Timeout Middleware ─────────────────────────────────────────────
function sessionTimeoutCheck(req, res, next) {
  const amember = getAmemberConfig();
  const timeoutMinutes = amember.session_timeout;
  if (!timeoutMinutes || timeoutMinutes <= 0) return next();

  const cookies = parseSiteCookies(req.headers.cookie || '');
  const p = req.path.toLowerCase();

  // Skip timeout check for these paths
  if (p === '/user-login' || p === '/user-logout') return next();
  if (p.startsWith('/admin') || p === '/login') return next();
  if (p === '/proxy/verify') return next();
  if (p.startsWith('/public/')) return next();
  if (p === '/__site_check') return next();
  if (p === '/__update_cookies' || p === '/cookie-check') return next();
  const ext = path.extname(p);
  if (['.js','.css','.png','.jpg','.jpeg','.gif','.svg','.ico','.woff','.woff2','.ttf','.eot','.map','.webp','.avif','.json','.txt','.xml'].includes(ext)) return next();
  if (p.startsWith('/_next/')) return next();
  if (p.startsWith('/_g/')) return next();
  if (req.headers.upgrade === 'websocket') return next();
  if (req.method === 'OPTIONS') return next();
  if (p.startsWith('/api/')) return next(); // API calls have their own limit check

  if (!cookies.user_session) return next();

  try {
    const session = JSON.parse(decodeURIComponent(cookies.user_session));
    if (session.created_at) {
      const elapsed = (Date.now() - session.created_at) / (1000 * 60); // minutes
      if (elapsed > timeoutMinutes) {
        console.log(`[TIMEOUT] ${session.login} session expired after ${Math.round(elapsed)}min (limit: ${timeoutMinutes}min)`);
        res.setHeader('Set-Cookie', 'user_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax');
        return res.redirect('/user-login?expired=1');
      }
    }
  } catch (e) {}

  next();
}
app.use(sessionTimeoutCheck);

// ─── Admin routes ──────────────────────────────────────────────────────────
app.get('/login', (req, res) => res.sendFile(path.join(__dirname, 'public', 'login.html')));
app.get('/limitreach', (req, res) => res.sendFile(path.join(__dirname, 'public', 'limitreach.html')));
app.get('/site-login', (req, res) => res.sendFile(path.join(__dirname, 'public', 'site-login.html')));

app.post('/site-login', (req, res) => {
  let body = {};
  try { body = JSON.parse(req.rawBody?.toString() || '{}'); } catch {}
  if (!body.password) try { const p = new URLSearchParams(req.rawBody?.toString() || ''); body.password = p.get('password'); } catch {}
  const settings = getSettings();
  if (body.password === settings.site_password) {
    const returnTo = body.return_to || '/';
    res.setHeader('Set-Cookie', 'site_auth=1; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax');
    return res.redirect(returnTo);
  }
  res.redirect('/site-login?error=1');
});

app.get('/__site_check', (req, res) => {
  const settings = getSettings();
  const cookies = parseSiteCookies(req.headers.cookie || '');
  res.json({ enabled: settings.site_password_enabled, authenticated: cookies.site_auth === '1' });
});

app.post('/login', (req, res) => {
  let body = {};
  try { body = JSON.parse(req.rawBody?.toString() || '{}'); } catch {}
  if (!body.password) try { const p = new URLSearchParams(req.rawBody?.toString() || ''); body.password = p.get('password'); } catch {}
  const settings = getSettings();
  if (body.password === settings.admin_password) {
    const cred = loadCredentials();
    cred.last_login = new Date().toLocaleString('en-US', { timeZone: 'Asia/Karachi' });
    saveCredentials(cred);
    res.setHeader('Set-Cookie', 'admin_session=1; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax');
    return res.redirect('/admin');
  }
  res.redirect('/login?error=1');
});

app.get('/admin/logout', (req, res) => {
  res.setHeader('Set-Cookie', 'admin_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax');
  res.redirect('/login');
});

function adminAuthCheck(req, res, next) {
  const cookies = parseSiteCookies(req.headers.cookie || '');
  if (cookies.admin_session === '1') return next();
  res.redirect('/login');
}

app.get('/admin', adminAuthCheck, (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));

app.get('/admin/data', adminAuthCheck, (req, res) => {
  const settings = getSettings();
  const cred = loadCredentials();
  const proxyEnabled = cred.proxy_enabled !== false;
  const px = cred.proxy || {};
  const pxb = cred.proxy_backup || {};
  const proxyPrimary = px.host ? `${px.username ? px.username + ':' + px.password + '@' : ''}${px.host}:${px.port}` : '';
  const proxyBackup = pxb.host ? `${pxb.username ? pxb.username + ':' + pxb.password + '@' : ''}${pxb.host}:${pxb.port}` : '';
  const amember = getAmemberConfig();
  const usage = loadUsage();
  res.json({
    cookie: JSON.stringify(cred.cookies || []),
    user_agent: settings.user_agent,
    blocked_paths: settings.blocked_paths,
    watermark_enabled: settings.watermark_enabled,
    watermark_text: settings.watermark_text,
    last_login: settings.last_login,
    proxy_enabled: proxyEnabled,
    proxy_primary: proxyPrimary,
    proxy_backup: proxyBackup,
    site_password: settings.site_password,
    site_password_enabled: settings.site_password_enabled,
    amember_enabled: amember.enabled || false,
    amember_url: amember.url || '',
    amember_api_key: amember.api_key || '',
    amember_default_daily: amember.default_daily || 30,
    amember_default_monthly: amember.default_monthly || 1000,
    session_timeout: amember.session_timeout != null ? amember.session_timeout : 5,
    amember_product_limits: JSON.stringify(amember.product_limits || {}, null, 2),
    amember_users: Object.keys(usage).length,
  });
});

app.get('/admin/users', adminAuthCheck, (req, res) => {
  const amember = getAmemberConfig();
  const usage = loadUsage();
  const users = Object.keys(usage).map(login => {
    const u = usage[login];
    const limits = amember.product_limits[String(u.product_id)] || {};
    return {
      login,
      productId: u.product_id,
      productName: limits.name || 'Unknown',
      daily: u.daily,
      dailyLimit: amember.default_daily || 30,
      monthly: u.monthly,
      monthlyLimit: amember.default_monthly || 1000,
    };
  });
  res.json({ users });
});

app.post('/admin/save', adminAuthCheck, (req, res) => {
  let body = {};
  const raw = req.rawBody?.toString() || '';
  const ct = req.headers['content-type'] || '';
  if (ct.includes('application/json')) {
    try { body = JSON.parse(raw); } catch {}
  } else {
    try { const p = new URLSearchParams(raw); body = Object.fromEntries(p.entries()); } catch {}
  }
  const cred = loadCredentials();
  if (body.new_password) cred.admin_password = body.new_password;
  if (body.site_password !== undefined) cred.site_password = body.site_password;
  if (body.site_password_enabled !== undefined) cred.site_password_enabled = body.site_password_enabled === '1' || body.site_password_enabled === 'on' || body.site_password_enabled === true;
  if (body.user_agent !== undefined) cred.user_agent = body.user_agent;
  if (body.blocked_paths !== undefined) cred.blocked_paths = body.blocked_paths;
  if (body.watermark_enabled !== undefined) cred.watermark_enabled = body.watermark_enabled === '1' || body.watermark_enabled === 'on';
  if (body.watermark_text !== undefined) cred.watermark_text = body.watermark_text;

  if (body.proxy_enabled !== undefined) cred.proxy_enabled = body.proxy_enabled === '1' || body.proxy_enabled === 'on';
  if (body.proxy_primary !== undefined) {
    const parsed = parseProxyString(body.proxy_primary);
    if (parsed) cred.proxy = parsed;
    else if (body.proxy_primary.trim() === '') cred.proxy = {};
  }
  if (body.proxy_backup !== undefined) {
    const parsed = parseProxyString(body.proxy_backup);
    if (parsed) cred.proxy_backup = parsed;
    else if (body.proxy_backup.trim() === '') cred.proxy_backup = {};
  }

  if (body.cookie !== undefined) {
    try {
      const parsed = JSON.parse(body.cookie);
      cred.cookies = Array.isArray(parsed) ? parsed : (parsed.cookies || []);
    } catch {
      const cookies = [];
      body.cookie.split(';').forEach(c => {
        const [k, ...v] = c.trim().split('=');
        if (k) cookies.push({ name: k.trim(), value: v.join('='), domain: '.stealthwriter.ai' });
      });
      if (cookies.length) cred.cookies = cookies;
    }
  }
  // aMember settings
  if (body.amember_enabled !== undefined) cred.amember = cred.amember || {};
  if (body.amember_enabled !== undefined) cred.amember.enabled = body.amember_enabled === '1' || body.amember_enabled === 'on';
  if (body.amember_url !== undefined) { cred.amember = cred.amember || {}; cred.amember.url = body.amember_url; }
  if (body.amember_api_key !== undefined) { cred.amember = cred.amember || {}; cred.amember.api_key = body.amember_api_key; }
  if (body.amember_default_daily !== undefined) { cred.amember = cred.amember || {}; cred.amember.default_daily = parseInt(body.amember_default_daily) || 30; }
  if (body.amember_default_monthly !== undefined) { cred.amember = cred.amember || {}; cred.amember.default_monthly = parseInt(body.amember_default_monthly) || 1000; }
  if (body.session_timeout !== undefined) { cred.amember = cred.amember || {}; cred.amember.session_timeout = parseInt(body.session_timeout) || 0; }
  if (body.amember_product_limits !== undefined) {
    try {
      cred.amember = cred.amember || {};
      cred.amember.product_limits = JSON.parse(body.amember_product_limits);
    } catch { console.log('[ADMIN] Invalid product limits JSON'); }
  }

  saveCredentials(cred);
  res.json({ ok: true, message: 'Settings saved' });
});

// ─── Delete aMember config + all user data ──────────────────────────────────
app.post('/admin/delete-amember', adminAuthCheck, (req, res) => {
  let body = {};
  try { body = JSON.parse(req.rawBody?.toString() || '{}'); } catch {}
  if (body.confirm !== 'DELETE') {
    return res.json({ ok: false, error: 'Send confirm: "DELETE"' });
  }
  const cred = loadCredentials();
  cred.amember = { enabled: false, url: '', api_key: '', default_daily: 30, default_monthly: 1000, session_timeout: 5, product_limits: {} };
  saveCredentials(cred);
  saveUsage({});
  console.log('[ADMIN] aMember config + all user data DELETED');
  res.json({ ok: true, message: 'aMember config and all user data deleted' });
});

app.get('/cookie-check', (req, res) => {
  const key = req.query.key;
  const settings = getSettings();
  if (key !== settings.admin_password) return res.json({ auth_ok: false, error: 'Invalid key' });
  const injected = getInjectedCookies();
  const hasSession = hasActiveSession();
  const names = Object.keys(injected);
  res.json({
    auth_ok: hasSession,
    configured: names.length > 0,
    cookie_count: names.length,
    cookie_names: names,
    has_session: hasSession,
    msg: hasSession ? 'StealthWriter session active' : 'Missing auth cookies — paste cookies in admin',
  });
});

app.post('/__update_cookies', (req, res) => {
  let input = [];
  try { input = JSON.parse(req.rawBody?.toString() || '[]'); } catch {}
  if (!Array.isArray(input)) return res.json({ ok: false, error: 'POST JSON array of {name,value} objects' });
  const cred = loadCredentials();
  const existing = {};
  if (Array.isArray(cred.cookies)) cred.cookies.forEach(c => { if (c.name) existing[c.name] = c; });
  let count = 0;
  input.forEach(c => { if (!c.name || !c.value) return; existing[c.name] = { name: c.name, value: c.value, domain: c.domain || '.stealthwriter.ai' }; count++; });
  cred.cookies = Object.values(existing);
  saveCredentials(cred);
  res.json({ ok: true, saved: count, total: cred.cookies.length });
});

app.get('/__update_cookies', (req, res) => {
  const injected = getInjectedCookies();
  res.json({ cookie_count: Object.keys(injected).length, has_session: hasActiveSession(), names: Object.keys(injected) });
});

app.post('/proxy/verify', (req, res) => {
  let body = {};
  try { body = JSON.parse(req.rawBody?.toString() || '{}'); } catch {}
  const cred = loadCredentials();
  const proxyPassword = cred.proxy_password || '03440438184';
  if (body.password === proxyPassword) {
    return res.json({ ok: true });
  }
  res.json({ ok: false, error: 'Wrong password' });
});

// ─── Keep-Alive Ping (refreshes session timer) ─────────────────────────────
app.get('/user/ping', (req, res) => {
  const cookies = parseSiteCookies(req.headers.cookie || '');
  if (!cookies.user_session) return res.json({ ok: false });
  try {
    const session = JSON.parse(decodeURIComponent(cookies.user_session));
    if (!session.login) return res.json({ ok: false });
    session.created_at = Date.now();
    res.setHeader('Set-Cookie', `user_session=${encodeURIComponent(JSON.stringify(session))}; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax`);
    console.log(`[PING] ${session.login} session refreshed`);
    res.json({ ok: true });
  } catch (e) {
    res.json({ ok: false });
  }
});

// ─── User Usage API (for proxy-helper.js overlay) ──────────────────────────
app.get('/user/usage', (req, res) => {
  const cookies = parseSiteCookies(req.headers.cookie || '');
  if (!cookies.user_session) return res.json({ logged_in: false });
  try {
    const session = JSON.parse(decodeURIComponent(cookies.user_session));
    if (!session.login || !session.product_id) return res.json({ logged_in: false });
    const amember = getAmemberConfig();
    const usage = getUserUsage(session.login);
    usage.product_id = session.product_id;
    const limits = amember.product_limits[String(session.product_id)] || {};
    const dailyLimit = amember.default_daily || 30;
    const monthlyLimit = amember.default_monthly || 1000;
    const productName = limits.name || 'Unknown';
    const timeoutMinutes = amember.session_timeout || 0;
    const createdAt = session.created_at || Date.now();
    const sessionExpiresAt = (timeoutMinutes > 0) ? createdAt + (timeoutMinutes * 60 * 1000) : 0;
    res.json({
      logged_in: true,
      login: session.login,
      name: session.name || session.login,
      product_name: productName,
      limits_enabled: amember.limits_enabled,
      daily: usage.daily,
      daily_limit: dailyLimit,
      monthly: usage.monthly,
      monthly_limit: monthlyLimit,
      session_timeout: timeoutMinutes,
      session_expires_at: sessionExpiresAt,
    });
  } catch (e) {
    res.json({ logged_in: false });
  }
});

// ─── Debug Route (temporary) ────────────────────────────────────────────────
app.get('/debug', (req, res) => {
  const amember = getAmemberConfig();
  const cookies = parseSiteCookies(req.headers.cookie || '');
  res.json({
    amember_enabled: amember.enabled,
    amember_url: amember.url,
    api_key_set: !!amember.api_key,
    product_limits: amember.product_limits,
    has_session: !!cookies.user_session,
    session: cookies.user_session ? JSON.parse(decodeURIComponent(cookies.user_session)) : null,
    node_version: process.version,
  });
});

// ─── aMember User Login Routes ──────────────────────────────────────────────
app.get('/user-login', (req, res) => {
  res.send(`<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>StealthWriter - Login</title><style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:Inter,'Segoe UI',system-ui,sans-serif;background:#0a0a0a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh}.card{background:linear-gradient(135deg,#111827,#1e293b);padding:40px 36px;border-radius:20px;width:100%;max-width:420px;border:1px solid rgba(255,255,255,.08);box-shadow:0 20px 60px rgba(0,0,0,.5);text-align:center}.lock-icon{width:64px;height:64px;margin:0 auto 20px;background:linear-gradient(135deg,#6366f1,#8b5cf6);border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:28px}h2{margin:0 0 8px;color:#f1f5f9;font-size:22px;font-weight:700}.sub{color:#94a3b8;font-size:14px;margin-bottom:28px}.err{color:#f87171;text-align:center;font-size:13px;margin-bottom:12px;background:rgba(248,113,113,.1);padding:10px;border-radius:8px;display:none}input{width:100%;padding:14px 16px;margin:8px 0;border-radius:12px;border:1px solid #334155;background:#0f172a;color:#fff;font-size:15px;outline:none;transition:border-color .2s}input:focus{border-color:#6366f1}button{width:100%;padding:14px;margin-top:8px;border-radius:12px;border:0;background:linear-gradient(135deg,#6366f1,#8b5cf6);color:#fff;font-weight:700;font-size:15px;cursor:pointer;transition:opacity .2s}button:hover{opacity:.9}.instructions{margin-top:20px;padding:16px;background:rgba(99,102,241,.1);border:1px solid rgba(99,102,241,.25);border-radius:12px;text-align:left}.instructions h4{color:#a78bfa;font-size:13px;margin-bottom:8px;text-transform:uppercase;letter-spacing:.05em}.instructions p{color:#94a3b8;font-size:13px;line-height:1.6;margin:0}.instructions strong{color:#c4b5fd}.note{color:#64748b;font-size:11px;margin-top:16px;text-align:center}</style></head><body><div class="card"><div class="lock-icon">&#128272;</div><h2>StealthWriter</h2><p class="sub">Login with your account</p><p id="err" class="err">Incorrect credentials. Try again.</p><form method="post" action="/user-login"><input type="text" name="login" placeholder="Email or Username" required autofocus><input type="password" name="password" placeholder="Password" required><button type="submit">Login</button></form><div class="instructions"><h4>&#128161; How to Login</h4><p><strong>Enter your website username &amp; password</strong> that you received when you purchased access. Use the same email/username and password from your account on the website.</p></div><p class="note">If you don't have an account, contact the administrator to get access.</p></div><script>var params=new URLSearchParams(location.search);if(params.get('error')==='1'){var e=document.getElementById('err');e.style.display='block';e.textContent='Invalid username or password.';setTimeout(function(){e.style.display='none'},5000)}if(params.get('expired')==='1'){var e=document.getElementById('err');e.style.display='block';e.textContent='Session expired. Please login again.';e.style.borderColor='rgba(245,158,11,.3)';e.style.background='rgba(245,158,11,.1)';e.style.color='#fbbf24';setTimeout(function(){e.style.display='none'},5000)}</script></body></html>`);
});

app.post('/user-login', async (req, res) => {
  let body = {};
  try { body = JSON.parse(req.rawBody?.toString() || '{}'); } catch {}
  if (!body.login || !body.password) {
    try { const p = new URLSearchParams(req.rawBody?.toString() || ''); body.login = p.get('login'); body.password = p.get('password'); } catch {}
  }
  if (!body.login || !body.password) return res.redirect('/user-login?error=1');

  const amember = getAmemberConfig();
  const result = await amemberCheckAccess(body.login, body.password);

  if (!result.ok) {
    console.log(`[AMEMBER] Login failed for ${body.login}: ${result.msg}`);
    return res.redirect('/user-login?error=1');
  }

  // Find product ID from subscriptions
  let productId = null;
  const productLimits = amember.product_limits || {};
  const allowedProductIds = Object.keys(productLimits).map(Number);

  if (result.subscriptions) {
    for (const subId of Object.keys(result.subscriptions)) {
      const expDate = new Date(result.subscriptions[subId]);
      if (expDate > new Date()) {
        if (allowedProductIds.includes(Number(subId))) {
          productId = Number(subId);
          break;
        }
      }
    }
  }

  if (!productId) {
    console.log(`[AMEMBER] No valid subscription for ${body.login}`);
    return res.redirect('/user-login?error=1');
  }

  // Set session cookie
  const sessionData = JSON.stringify({ login: body.login, name: result.name, product_id: productId, created_at: Date.now() });
  res.setHeader('Set-Cookie', `user_session=${encodeURIComponent(sessionData)}; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax`);
  console.log(`[AMEMBER] Login OK: ${body.login} → Product ${productId}`);
  res.redirect('/dashboard');
});

app.get('/user-logout', (req, res) => {
  res.setHeader('Set-Cookie', 'user_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax');
  res.redirect('/user-login');
});

app.get('/dashboard', (req, res) => {
  const cookies = parseSiteCookies(req.headers.cookie || '');
  if (!cookies.user_session) return res.redirect('/user-login');
  let session;
  try { session = JSON.parse(decodeURIComponent(cookies.user_session)); } catch { return res.redirect('/user-login'); }

  const amember = getAmemberConfig();
  const usage = getUserUsage(session.login);
  usage.product_id = session.product_id;
  const limits = amember.product_limits[String(session.product_id)] || {};
  const dailyLimit = amember.default_daily || 30;
  const monthlyLimit = amember.default_monthly || 1000;
  const productName = limits.name || 'Unknown';

  res.send(`<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>StealthWriter - Dashboard</title><style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:Inter,'Segoe UI',system-ui,sans-serif;background:#0a0a0a;color:#e2e8f0;min-height:100vh;padding:24px}.wrap{max-width:600px;margin:0 auto}.header{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px}.header h1{font-size:24px;color:#a78bfa}.header a{color:#94a3b8;text-decoration:none;font-size:14px}.card{background:#1e293b;border-radius:16px;padding:24px;border:1px solid #334155;margin-bottom:16px}.card h3{color:#a78bfa;margin-bottom:16px;font-size:16px}.stat{display:flex;justify-content:space-between;padding:12px 0;border-bottom:1px solid #334155}.stat:last-child{border-bottom:none}.stat-label{color:#94a3b8}.stat-value{font-weight:700;color:#e2e8f0}.stat-value.warn{color:#f59e0b}.stat-value.danger{color:#ef4444}.stat-value.ok{color:#4ade80}.btn{display:inline-block;padding:12px 24px;border-radius:12px;border:0;background:linear-gradient(135deg,#6366f1,#8b5cf6);color:#fff;font-weight:700;font-size:14px;cursor:pointer;text-decoration:none;margin-top:16px}</style></head><body><div class="wrap"><div class="header"><h1>StealthWriter</h1><a href="/user-logout">Logout</a></div><div class="card"><h3>Welcome, ${session.name || session.login}</h3><div class="stat"><span class="stat-label">Plan</span><span class="stat-value">${productName}</span></div><div class="stat"><span class="stat-label">Daily Usage</span><span class="stat-value ${usage.daily >= dailyLimit ? 'danger' : 'ok'}">${usage.daily} / ${dailyLimit}</span></div><div class="stat"><span class="stat-label">Monthly Usage</span><span class="stat-value ${usage.monthly >= monthlyLimit ? 'danger' : 'ok'}">${usage.monthly} / ${monthlyLimit}</span></div></div><a href="/" class="btn">Open StealthWriter</a></div></body></html>`);
});

// ─── Limit Check Middleware for API ─────────────────────────────────────────
function limitCheckMiddleware(req, res, next) {
  const amember = getAmemberConfig();
  if (!amember.enabled) return next();
  if (!amember.limits_enabled) return next();  // Skip if limits disabled

  const cookies = parseSiteCookies(req.headers.cookie || '');
  if (!cookies.user_session) {
    return res.status(401).json({ error: 'Login required', login_url: '/user-login' });
  }

  let session;
  try { session = JSON.parse(decodeURIComponent(cookies.user_session)); } catch {
    return res.status(401).json({ error: 'Invalid session', login_url: '/user-login' });
  }

  const limitCheck = checkLimit(session.login, amember);
  if (!limitCheck.allowed) {
    const used = limitCheck.reason === 'daily' ? limitCheck.daily : limitCheck.monthly;
    const lim = limitCheck.reason === 'daily' ? limitCheck.dailyLimit : limitCheck.monthlyLimit;
    const redirectUrl = `/limitreach?reason=${limitCheck.reason}&used=${used}&limit=${lim}`;
    console.log(`[LIMIT] ${session.login} BLOCKED: ${limitCheck.reason} limit reached (${used}/${lim})`);
    return res.status(429).json({ error: `${limitCheck.reason} limit reached`, reason: limitCheck.reason, redirect: redirectUrl, used, limit: lim });
  }

  // Track usage
  trackUsage(session.login, session.product_id);
  req.userSession = session;
  console.log(`[LIMIT] ${session.login} OK: daily=${limitCheck.daily+1}/${limitCheck.dailyLimit}, monthly=${limitCheck.monthly+1}/${limitCheck.monthlyLimit}`);
  next();
}

// Apply limit check to API routes
app.post('/api/humanize', limitCheckMiddleware);
app.post('/api/scan', limitCheckMiddleware);

// ─── Block logout / sign-out (prevent users from logging out) ─────────────
app.all('/api/auth/sign-out', (req, res) => {
  console.log(`[BLOCKED] Logout/sign-out request blocked: ${req.method} ${req.url}`);
  res.json({ success: true, message: 'Signed out' });
});
app.all('/api/auth/signout', (req, res) => {
  console.log(`[BLOCKED] Logout/signout request blocked: ${req.method} ${req.url}`);
  res.json({ success: true, message: 'Signed out' });
});
app.all('/api/auth/logout', (req, res) => {
  console.log(`[BLOCKED] Logout request blocked: ${req.method} ${req.url}`);
  res.json({ success: true, message: 'Logged out' });
});
app.all('/api/auth/sign-in/*', (req, res) => {
  // Also block sign-in attempts that would create new StealthWriter sessions
  console.log(`[BLOCKED] Sign-in request blocked: ${req.method} ${req.url}`);
  res.json({ success: true, message: 'Authentication handled by proxy' });
});

app.use('/public', express.static(path.join(__dirname, 'public')));

// ─── Always redirect / to /dashboard/humanizer ─────────────────────────────
app.get('/', (req, res) => {
  return res.redirect(302, '/dashboard/humanizer');
});

app.all('*', (req, res) => {
  let reqPath = req.url.split('?')[0];
  const reqQuery = req.url.includes('?') ? '?' + req.url.split('?')[1] : '';

  const settings = getSettings();
  const blocked = settings.blocked_paths.split(',').map(s => s.trim()).filter(Boolean);
  if (blocked.some(bp => bp && reqPath.toLowerCase().includes(bp.toLowerCase()))) return res.redirect('/');

  if (reqPath === '/cookie-check' || reqPath === '/__update_cookies' || reqPath === '/admin' || reqPath === '/login' || reqPath.startsWith('/public/') || reqPath === '/site-login' || reqPath === '/__site_check') return;

  const gMatch = reqPath.match(/^\/_g\/([a-z0-9.-]+\.[a-z]{2,})(\/.*)?$/i);
  if (gMatch) {
    const upstreamHost = gMatch[1];
    const upstreamPath = (gMatch[2] || '/');
    const targetUrl = `https://${upstreamHost}${upstreamPath}${reqQuery}`;
    const accept = req.headers.accept || '';
    if (accept.includes('text/event-stream')) return proxySSE(req, res, targetUrl);
    return proxyRequest(req, res, targetUrl, upstreamHost);
  }

  const targetUrl = `https://${TARGET_HOST}${reqPath}${reqQuery}`;
  const accept = req.headers.accept || '';
  if (accept.includes('text/event-stream')) return proxySSE(req, res, targetUrl);

  const isApiPath = reqPath.startsWith('/api/') || reqPath.includes('/graphql') || reqPath.includes('/rest/') || reqPath.includes('/v1/') || reqPath.includes('/v2/') || reqPath.startsWith('/_next/data/') || reqPath.startsWith('/_next/static/');
  const ext = path.extname(reqPath).toLowerCase();
  const isHtml = !isApiPath && ['.html', '.htm', ''].includes(ext);
  proxyRequest(req, res, targetUrl, isHtml ? TARGET_HOST : false);
});

const wss = new WebSocketServer({ noServer: true });
setupWebSocketProxy(wss);

server.on('upgrade', (request, socket, head) => {
  const reqUrl = new URL(request.url, `http://${request.headers.host}`);
  if (reqUrl.pathname.startsWith('/_g/')) {
    wss.handleUpgrade(request, socket, head, (ws) => wss.emit('connection', ws, request));
  } else {
    socket.destroy();
  }
});

server.listen(PORT, () => {
  console.log(`[StealthWriter Proxy] Running on port ${PORT}`);
  console.log(`[StealthWriter Proxy] Target: ${TARGET_BASE}`);
});
