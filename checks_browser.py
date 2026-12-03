import asyncio
import threading
import time
from urllib.parse import urlparse

from playwright.async_api import async_playwright

from netguard import guard_async_context

__all__ = ["run_browser_checks"]

_TRACKERS = [
    ("Google Tag Manager", ["googletagmanager.com", "tagmanager.google.com"], ["googletagmanager.com"]),
    ("Google Analytics", ["google-analytics.com", "google-analytics.net", "analytics.google.com"], ["google-analytics.com", "/collect", "gtag/js"]),
    ("Google Ads and DoubleClick", ["doubleclick.net", "googleadservices.com", "googlesyndication.com", "ads.google.com"], ["doubleclick.net", "googleadservices.com", "googlesyndication.com", "google.com/pagead", "/pagead/"]),
    ("Meta Pixel", ["connect.facebook.net", "facebook.net"], ["connect.facebook.net", "facebook.net/tr"]),
    ("TikTok Pixel", ["analytics.tiktok.com", "business-api.tiktok.com"], ["analytics.tiktok.com"]),
    ("Hotjar", ["hotjar.com"], ["hotjar.com"]),
    ("Microsoft Clarity", ["clarity.ms", "c.clarity.ms", "www.clarity.ms", "a.clarity.ms"], ["clarity.ms"]),
    ("Microsoft Advertising", ["bat.bing.com", "c.bing.com"], ["bat.bing.com"]),
    ("LinkedIn Insight", ["snap.licdn.com"], ["snap.licdn.com"]),
    ("X Ads", ["ads-twitter.com", "analytics.twitter.com", "static.ads-twitter.com", "ads.twitter.com"], ["ads-twitter.com", "analytics.twitter.com"]),
    ("Pinterest Tag", ["s.pinimg.com", "analytics.pinterest.com"], ["s.pinimg.com", "pinterest.com/tr"]),
    ("Snapchat Pixel", ["sc-static.net", "snapchat.com"], ["sc-static.net"]),
    ("Klaviyo", ["klaviyo.com"], ["klaviyo.com"]),
]

_METRICS_JS = r"""
() => {
  function isVisible(el) {
    if (!el || !el.getBoundingClientRect) return false;
    var rect = el.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) return false;
    var style = window.getComputedStyle(el);
    if (!style) return false;
    if (style.display === "none") return false;
    if (style.visibility === "hidden" || style.visibility === "collapse") return false;
    if (parseFloat(style.opacity) === 0) return false;
    return true;
  }
  function ownText(el) {
    return ((el.innerText || el.textContent || "") + "").trim();
  }
  var consentBannerFound = false;
  try {
    var consentWords = /cookie|consent|galletas|consentimiento/;
    var controlWords = /accept|reject|decline|agree|aceptar|rechazar|permitir|allow|denegar|guardar|save|continue|continuar/;
    var all = document.querySelectorAll("body *");
    for (var i = 0; i < all.length; i++) {
      var el = all[i];
      if (!isVisible(el)) continue;
      var txt = ownText(el);
      if (!txt) continue;
      if (txt.length > 3000) continue;
      if (!consentWords.test(txt.toLowerCase())) continue;
      var controls = el.querySelectorAll('button, a, input[type="button"], input[type="submit"], input[type="reset"], [role="button"]');
      var hasControl = false;
      for (var j = 0; j < controls.length; j++) {
        var c = controls[j];
        if (!isVisible(c)) continue;
        var ct = (ownText(c) + " " + (c.getAttribute("aria-label") || "") + " " + (c.getAttribute("value") || "") + " " + (c.getAttribute("title") || "")).toLowerCase();
        if (controlWords.test(ct)) { hasControl = true; break; }
      }
      if (hasControl) { consentBannerFound = true; break; }
    }
  } catch (e) {}
  var unnamedLinks = 0;
  try {
    document.querySelectorAll("a").forEach(function(el) {
      if (!isVisible(el)) return;
      var txt = ownText(el);
      var aria = (el.getAttribute("aria-label") || "").trim();
      var labelledby = (el.getAttribute("aria-labelledby") || "").trim();
      var title = (el.getAttribute("title") || "").trim();
      var imgDesc = "";
      el.querySelectorAll("img").forEach(function(img) {
        var alt = (img.getAttribute("alt") || "").trim();
        var carica = (img.getAttribute("aria-label") || "").trim();
        var ititle = (img.getAttribute("title") || "").trim();
        if (alt || carica || ititle) imgDesc = "x";
      });
      el.querySelectorAll("input[type='image']").forEach(function(inp) {
        var alt2 = (inp.getAttribute("alt") || "").trim();
        if (alt2) imgDesc = "x";
      });
      if (!txt && !aria && !labelledby && !title && !imgDesc) unnamedLinks++;
    });
  } catch (e) {}
  var unnamedButtons = 0;
  try {
    document.querySelectorAll('button, input[type="button"], input[type="submit"], input[type="reset"], [role="button"]').forEach(function(el) {
      if (!isVisible(el)) return;
      var txt = ownText(el);
      var val = (el.getAttribute("value") || "").trim();
      var aria = (el.getAttribute("aria-label") || "").trim();
      var labelledby = (el.getAttribute("aria-labelledby") || "").trim();
      var title = (el.getAttribute("title") || "").trim();
      var imgDesc = "";
      if (el.querySelectorAll) {
        el.querySelectorAll("img").forEach(function(img) {
          var alt = (img.getAttribute("alt") || "").trim();
          var carica = (img.getAttribute("aria-label") || "").trim();
          if (alt || carica) imgDesc = "x";
        });
      }
      if (!txt && !val && !aria && !labelledby && !title && !imgDesc) unnamedButtons++;
    });
  } catch (e) {}
  var inputsWithoutLabel = 0;
  try {
    var labelFors = {};
    document.querySelectorAll("label[for]").forEach(function(l) {
      var f = l.getAttribute("for");
      if (f) labelFors[f] = true;
    });
    var textTypes = {text: true, search: true, email: true, password: true, tel: true, url: true, number: true, "": true};
    document.querySelectorAll("input, select, textarea").forEach(function(el) {
      if (!isVisible(el)) return;
      if (el.tagName === "INPUT") {
        var t = (el.getAttribute("type") || "text").toLowerCase();
        if (!textTypes.hasOwnProperty(t)) return;
      }
      var has = false;
      var id = el.getAttribute("id") || "";
      if (id && labelFors[id]) has = true;
      try { if (el.closest && el.closest("label")) has = true; } catch (e2) {}
      if ((el.getAttribute("aria-label") || "").trim()) has = true;
      if ((el.getAttribute("aria-labelledby") || "").trim()) has = true;
      if ((el.getAttribute("placeholder") || "").trim()) has = true;
      if (!has) inputsWithoutLabel++;
    });
  } catch (e) {}
  var duplicateIds = 0;
  try {
    var counts = {};
    document.querySelectorAll("[id]").forEach(function(el) {
      var id = el.getAttribute("id") || "";
      if (!id) return;
      counts[id] = (counts[id] || 0) + 1;
    });
    Object.keys(counts).forEach(function(k) { if (counts[k] > 1) duplicateIds++; });
  } catch (e) {}
  var pageText = "";
  try {
    if (document.body) {
      pageText = (document.body.innerText || "").trim();
      if (!pageText) {
        var clone = document.body.cloneNode(true);
        clone.querySelectorAll("script,style,noscript").forEach(function(n) { n.remove(); });
        pageText = (clone.textContent || "").replace(/\s+/g, " ").trim();
      }
    }
  } catch (e) {}
  var privacyLink = "";
  try {
    var links = document.querySelectorAll("a[href]");
    for (var k = 0; k < links.length; k++) {
      var a = links[k];
      var atxt = ownText(a).toLowerCase();
      var ahref = (a.href || "").toLowerCase();
      if (atxt.indexOf("privacy") !== -1 || atxt.indexOf("privacidad") !== -1 || ahref.indexOf("privacy") !== -1 || ahref.indexOf("privacidad") !== -1) {
        privacyLink = a.href || "";
        break;
      }
    }
  } catch (e) {}
  var lcpSeconds = null;
  try {
    if (typeof window.__lcpMs === "number" && window.__lcpMs > 0) {
      lcpSeconds = Math.round((window.__lcpMs / 1000) * 100) / 100;
    } else if (typeof window.__lcpSeconds === "number" && window.__lcpSeconds > 0) {
      lcpSeconds = Math.round(window.__lcpSeconds * 100) / 100;
    } else {
      var lcpEntries = [];
      try { lcpEntries = performance.getEntriesByType("largest-contentful-paint") || []; } catch (e3) {}
      if (lcpEntries && lcpEntries.length) {
        var maxMs = 0;
        for (var m = 0; m < lcpEntries.length; m++) {
          if (lcpEntries[m].startTime > maxMs) maxMs = lcpEntries[m].startTime;
        }
        if (maxMs > 0) lcpSeconds = Math.round((maxMs / 1000) * 100) / 100;
      }
    }
  } catch (e) {}
  var domNodes = 0;
  try { domNodes = document.querySelectorAll("*").length; } catch (e) {}
  return {
    consent_banner_found: consentBannerFound,
    unnamed_links: unnamedLinks,
    unnamed_buttons: unnamedButtons,
    inputs_without_label: inputsWithoutLabel,
    duplicate_ids: duplicateIds,
    page_text: pageText.slice(0, 12000),
    privacy_link: privacyLink,
    lcp_seconds: lcpSeconds,
    dom_nodes: domNodes
  };
}
"""

_INIT_JS = r"""
window.__layoutShift = 0;
try {
  var __observer = new PerformanceObserver(function(list) {
    var entries = list.getEntries();
    for (var i = 0; i < entries.length; i++) {
      if (!entries[i].hadRecentInput) {
        window.__layoutShift += entries[i].value;
      }
    }
  });
  __observer.observe({type: "layout-shift", buffered: true});
  window.__layoutShiftObserver = __observer;
} catch (e) {}
window.__lcpMs = 0;
window.__lcpSeconds = null;
try {
  var __lcpObserver = new PerformanceObserver(function(list) {
    var entries = list.getEntries();
    for (var i = 0; i < entries.length; i++) {
      if (entries[i].startTime > window.__lcpMs) {
        window.__lcpMs = entries[i].startTime;
      }
    }
    if (window.__lcpMs > 0) window.__lcpSeconds = window.__lcpMs / 1000;
  });
  __lcpObserver.observe({type: "largest-contentful-paint", buffered: true});
  window.__lcpObserver = __lcpObserver;
} catch (e) {}
"""


def _empty_result(message):
    try:
        return {
            "requests_total": 0,
            "transfer_kb": 0,
            "third_party_hosts": 0,
            "trackers_before_consent": [],
            "consent_banner_found": False,
            "console_errors": [],
            "failed_requests": [],
            "mixed_content": 0,
            "layout_shift": 0.0,
            "unnamed_links": 0,
            "unnamed_buttons": 0,
            "inputs_without_label": 0,
            "duplicate_ids": 0,
            "page_text": "",
            "privacy_link": "",
            "load_seconds": 0.0,
            "lcp_seconds": None,
            "dom_nodes": 0,
            "error": str(message)[:200] if message else "Page could not be opened",
        }
    except Exception:
        return {
            "requests_total": 0,
            "transfer_kb": 0,
            "third_party_hosts": 0,
            "trackers_before_consent": [],
            "consent_banner_found": False,
            "console_errors": [],
            "failed_requests": [],
            "mixed_content": 0,
            "layout_shift": 0.0,
            "unnamed_links": 0,
            "unnamed_buttons": 0,
            "inputs_without_label": 0,
            "duplicate_ids": 0,
            "page_text": "",
            "privacy_link": "",
            "load_seconds": 0.0,
            "lcp_seconds": None,
            "dom_nodes": 0,
            "error": "Page could not be opened",
        }


def _normalize_url(url):
    try:
        text = str(url).strip() if url is not None else ""
        if not text:
            return ""
        lower = text.lower()
        if lower.startswith("http://") or lower.startswith("https://"):
            return text
        return "https://" + text
    except Exception:
        return ""


def _tracker_name(host, url_lower):
    try:
        h = (host or "").lower()
        if not h:
            return None
        for name, hosts, substrings in _TRACKERS:
            for suffix in hosts:
                s = str(suffix).lower()
                if not s:
                    continue
                if h == s or h.endswith("." + s):
                    return name
        if h == "facebook.com" or h.endswith(".facebook.com"):
            try:
                path = urlparse(url_lower or "").path or ""
            except Exception:
                path = ""
            if str(path).lower().startswith("/tr"):
                return "Meta Pixel"
        return None
    except Exception:
        return None


async def _collect(normalized_url):
    try:
        parsed = urlparse(normalized_url)
        page_host = (parsed.hostname or "").lower()
        if not page_host:
            return _empty_result("Invalid URL")
        requests_total = 0
        transfer_bytes = 0
        third_hosts = set()
        trackers = []
        tracker_seen = set()
        console_errors = []
        failed_requests = []
        request_schemes = []

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=True,
                args=["--ignore-certificate-errors", "--disable-dev-shm-usage", "--no-sandbox"],
            )
            try:
                context = await browser.new_context(
                    viewport={"width": 1366, "height": 768},
                    ignore_https_errors=True,
                    locale="en-US",
                    user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
                )
                await guard_async_context(context)
                page = await context.new_page()

                def _on_request(req):
                    nonlocal requests_total
                    try:
                        requests_total += 1
                        u = req.url or ""
                        p = urlparse(u)
                        host = (p.hostname or "").lower()
                        scheme = (p.scheme or "").lower()
                        request_schemes.append(scheme)
                        if host and host != page_host:
                            third_hosts.add(host)
                        if host:
                            tname = _tracker_name(host, u.lower())
                            if tname:
                                if tname not in tracker_seen:
                                    tracker_seen.add(tname)
                                    trackers.append({"name": tname, "host": host})
                    except Exception:
                        pass

                def _on_response(resp):
                    nonlocal transfer_bytes
                    try:
                        headers = {}
                        try:
                            headers = resp.headers or {}
                        except Exception:
                            headers = {}
                        length = None
                        for key, value in headers.items():
                            if str(key).lower() == "content-length":
                                length = value
                                break
                        if length is not None:
                            try:
                                transfer_bytes += int(str(length).strip())
                            except Exception:
                                pass
                        try:
                            status = int(resp.status)
                        except Exception:
                            status = 0
                        if status >= 400:
                            u2 = resp.url or ""
                            host2 = (urlparse(u2).hostname or "").lower()
                            if host2 == page_host and len(failed_requests) < 5:
                                failed_requests.append(u2)
                    except Exception:
                        pass

                def _on_console(msg):
                    try:
                        if getattr(msg, "type", "") == "error":
                            if len(console_errors) < 5:
                                text = getattr(msg, "text", "") or ""
                                console_errors.append(str(text)[:200])
                    except Exception:
                        pass

                def _on_pageerror(err):
                    try:
                        if len(console_errors) < 5:
                            console_errors.append(str(err)[:200])
                    except Exception:
                        pass

                try:
                    page.on("request", _on_request)
                except Exception:
                    pass
                try:
                    page.on("response", _on_response)
                except Exception:
                    pass
                try:
                    page.on("console", _on_console)
                except Exception:
                    pass
                try:
                    page.on("pageerror", _on_pageerror)
                except Exception:
                    pass
                try:
                    await page.add_init_script(_INIT_JS)
                except Exception:
                    pass

                load_seconds = 0.0
                try:
                    _nav_start = time.perf_counter()
                    await page.goto(normalized_url, timeout=25000, wait_until="load")
                    load_seconds = round(time.perf_counter() - _nav_start, 2)
                except Exception as exc:
                    return _empty_result(str(exc)[:200] or "Page could not be opened")

                try:
                    await page.wait_for_timeout(4000)
                except Exception:
                    pass

                layout_shift = 0.0
                try:
                    value = await page.evaluate("() => window.__layoutShift || 0")
                    layout_shift = round(float(value), 3)
                except Exception:
                    layout_shift = 0.0

                data = {}
                try:
                    result = await page.evaluate(_METRICS_JS)
                    if isinstance(result, dict):
                        data = result
                except Exception:
                    data = {}

                lcp_seconds = None
                try:
                    _lcp_raw = data.get("lcp_seconds")
                    if _lcp_raw is not None and not isinstance(_lcp_raw, bool):
                        lcp_seconds = round(float(_lcp_raw), 2)
                except Exception:
                    lcp_seconds = None
                dom_nodes = 0
                try:
                    dom_nodes = int(data.get("dom_nodes") or 0)
                except Exception:
                    dom_nodes = 0

                if lcp_seconds is None or not dom_nodes:
                    try:
                        _extra = await page.evaluate(
                            "() => { var lcp = null; try { if (typeof window.__lcpMs === 'number' && window.__lcpMs > 0) { lcp = Math.round((window.__lcpMs / 1000) * 100) / 100; } else { var entries = []; try { entries = performance.getEntriesByType('largest-contentful-paint') || []; } catch (e) {} if (entries && entries.length) { var maxMs = 0; for (var i = 0; i < entries.length; i++) { if (entries[i].startTime > maxMs) maxMs = entries[i].startTime; } if (maxMs > 0) lcp = Math.round((maxMs / 1000) * 100) / 100; } } } catch (e) {} var dom = 0; try { dom = document.querySelectorAll('*').length; } catch (e) {} return {lcp_seconds: lcp, dom_nodes: dom}; }"
                        )
                        if isinstance(_extra, dict):
                            if lcp_seconds is None and _extra.get("lcp_seconds") is not None:
                                try:
                                    lcp_seconds = round(float(_extra.get("lcp_seconds")), 2)
                                except Exception:
                                    pass
                            if not dom_nodes and _extra.get("dom_nodes"):
                                try:
                                    dom_nodes = int(_extra.get("dom_nodes"))
                                except Exception:
                                    pass
                    except Exception:
                        pass

                final_scheme = ""
                try:
                    final_scheme = (urlparse(page.url or "").scheme or "").lower()
                except Exception:
                    final_scheme = ""
                if not final_scheme:
                    final_scheme = (parsed.scheme or "").lower()
                mixed_content = 0
                if final_scheme == "https":
                    mixed_content = 0
                    for scheme in request_schemes:
                        if scheme == "http":
                            mixed_content += 1

                try:
                    consent_value = bool(data.get("consent_banner_found"))
                except Exception:
                    consent_value = False
                try:
                    page_text = str(data.get("page_text") or "")[:12000]
                except Exception:
                    page_text = ""
                try:
                    privacy_link = str(data.get("privacy_link") or "")
                except Exception:
                    privacy_link = ""

                def _as_int(key):
                    try:
                        return int(data.get(key) or 0)
                    except Exception:
                        return 0

                return {
                    "requests_total": int(requests_total),
                    "transfer_kb": int(transfer_bytes // 1024),
                    "third_party_hosts": int(len(third_hosts)),
                    "trackers_before_consent": list(trackers),
                    "consent_banner_found": consent_value,
                    "console_errors": list(console_errors[:5]),
                    "failed_requests": list(failed_requests[:5]),
                    "mixed_content": int(mixed_content),
                    "layout_shift": float(round(float(layout_shift), 3)),
                    "unnamed_links": _as_int("unnamed_links"),
                    "unnamed_buttons": _as_int("unnamed_buttons"),
                    "inputs_without_label": _as_int("inputs_without_label"),
                    "duplicate_ids": _as_int("duplicate_ids"),
                    "page_text": page_text,
                    "privacy_link": privacy_link,
                    "load_seconds": float(round(float(load_seconds), 2)),
                    "lcp_seconds": lcp_seconds,
                    "dom_nodes": int(dom_nodes),
                    "error": None,
                }
            finally:
                try:
                    await browser.close()
                except Exception:
                    pass
    except Exception as exc:
        return _empty_result(str(exc)[:200] or "Page could not be opened")


def run_browser_checks(url):
    try:
        normalized = _normalize_url(url)
        if not normalized:
            return _empty_result("Invalid URL")
        try:
            result = asyncio.run(_collect(normalized))
            if isinstance(result, dict):
                return result
            return _empty_result("Page could not be opened")
        except RuntimeError:
            holder = {}

            def _target():
                try:
                    holder["result"] = asyncio.run(_collect(normalized))
                except Exception as exc:
                    holder["error"] = exc

            worker = threading.Thread(target=_target, daemon=True)
            worker.start()
            worker.join()
            if "result" in holder and isinstance(holder["result"], dict):
                return holder["result"]
            if "error" in holder:
                return _empty_result(str(holder["error"])[:200] or "Page could not be opened")
            return _empty_result("Page could not be opened")
    except Exception as exc:
        return _empty_result(str(exc)[:200] or "Page could not be opened")
