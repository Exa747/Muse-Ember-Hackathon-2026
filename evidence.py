import asyncio
import os
import threading

from playwright.async_api import async_playwright

_HANDLED_CHECKS = (
    "mobile_overflow",
    "small_text",
    "small_tap_targets",
    "images_alt",
    "dead_links",
    "mobile_viewport_meta",
    "visual_glitch",
)

_PLAIN_CHECKS = ("mobile_viewport_meta", "visual_glitch")

_PHONE_USER_AGENT = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
    "Mobile/15E148 Safari/604.1"
)

_MARK_JS = """
(checkData) => {
  const check = checkData.check;
  const dead = checkData.dead || [];
  const candidates = [];
  const seen = new Set();
  function isVisible(el) {
    if (!el || el === document.documentElement || el === document.body) return false;
    const tag = el.tagName ? el.tagName.toLowerCase() : '';
    if (['script', 'style', 'noscript', 'template', 'head', 'html'].includes(tag)) return false;
    try {
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') return false;
    } catch (e) {
      return false;
    }
    const r = el.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) return false;
    return true;
  }
  function add(el) {
    if (!el || seen.has(el)) return;
    seen.add(el);
    candidates.push(el);
  }
  if (check === 'images_alt') {
    const all = Array.from(document.querySelectorAll('img'));
    for (const el of all) {
      if (!isVisible(el)) continue;
      const alt = el.getAttribute('alt');
      if (alt === null || alt.trim() === '') add(el);
    }
  } else if (check === 'small_tap_targets') {
    const all = Array.from(document.querySelectorAll('a, button, input, select'));
    for (const el of all) {
      if (!isVisible(el)) continue;
      const r = el.getBoundingClientRect();
      if (r.width < 32 || r.height < 32) add(el);
    }
  } else if (check === 'dead_links') {
    const all = Array.from(document.querySelectorAll('a[href]'));
    for (const el of all) {
      if (!isVisible(el)) continue;
      const href = el.href;
      if (dead.includes(href)) add(el);
    }
  } else if (check === 'small_text') {
    const all = Array.from(document.querySelectorAll('*'));
    for (const el of all) {
      if (!isVisible(el)) continue;
      let hasText = false;
      for (const n of el.childNodes) {
        if (n.nodeType === 3 && n.textContent.trim() !== '') { hasText = true; break; }
      }
      if (!hasText) continue;
      const size = parseFloat(window.getComputedStyle(el).fontSize);
      if (!isNaN(size) && size < 12) add(el);
    }
  } else if (check === 'mobile_overflow') {
    const all = Array.from(document.querySelectorAll('*'));
    for (const el of all) {
      if (!isVisible(el)) continue;
      const r = el.getBoundingClientRect();
      if (r.left < -1 || r.right > window.innerWidth + 1) add(el);
    }
  }
  const markedEls = candidates.slice(0, 12);
  markedEls.forEach((el, idx) => {
    try {
      el.style.setProperty('outline', '3px solid red', 'important');
      el.style.setProperty('outline-offset', '0px', 'important');
    } catch (e) {
      el.style.outline = '3px solid red';
    }
    const r = el.getBoundingClientRect();
    const label = document.createElement('div');
    label.textContent = String(idx + 1);
    label.style.cssText = 'position:absolute; left:' + (r.left + window.scrollX) + 'px; top:' + (r.top + window.scrollY) + 'px; background:red; color:white; font-weight:bold; font-size:12px; line-height:12px; padding:2px 4px; z-index:2147483647; pointer-events:none; border:1px solid white;';
    try {
      document.body.appendChild(label);
    } catch (e) {
      document.documentElement.appendChild(label);
    }
  });
  if (markedEls.length > 0) {
    try {
      markedEls[0].scrollIntoView({block: 'start', inline: 'nearest'});
      window.scrollBy(0, -10);
    } catch (e) {}
  }
  return markedEls.length;
}
"""


def _with_scheme(address):
    try:
        if not isinstance(address, str):
            return ""
        value = address.strip()
        if not value:
            return ""
        if "://" not in value:
            value = "https://" + value
        return value
    except Exception:
        return ""


def _collect_checks(findings):
    try:
        checks = []
        if not isinstance(findings, list):
            return checks
        for item in findings:
            try:
                if not isinstance(item, dict):
                    continue
                check = item.get("check")
                if check in _HANDLED_CHECKS and check not in checks:
                    checks.append(check)
            except Exception:
                continue
        return checks
    except Exception:
        return []


def _caption(check, marked):
    try:
        if check == "mobile_viewport_meta":
            return "Phone screen screenshot showing the first screen of the page."
        if check == "visual_glitch":
            return "Phone screen screenshot showing the first screen of the page."
        noun = "elements"
        description = ""
        if check == "mobile_overflow":
            noun = "elements"
            description = "sticking out past the phone screen edge"
        elif check == "small_text":
            noun = "elements"
            description = "with text under 12 pixels"
        elif check == "small_tap_targets":
            noun = "tap targets"
            description = "smaller than 32 pixels"
        elif check == "images_alt":
            noun = "images"
            description = "with no description"
        elif check == "dead_links":
            noun = "dead links"
            description = "with broken addresses"
        else:
            return "Elements outlined in red on a phone screen."
        if marked == 1:
            singular = noun
            if noun.endswith("s") and noun != "images":
                singular = noun[:-1]
            elif noun == "images":
                singular = "image"
            elif noun == "dead links":
                singular = "dead link"
            return "%s %s %s, outlined in red on a phone screen." % (marked, singular, description)
        return "%s %s %s, outlined in red on a phone screen." % (marked, noun, description)
    except Exception:
        return "Elements outlined in red on a phone screen."


async def _capture_async(url, out_dir, checks, dead_links):
    results = {}
    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=True)
            try:
                for check in checks:
                    page = None
                    try:
                        page = await browser.new_page(
                            viewport={"width": 390, "height": 844},
                            device_scale_factor=2,
                            has_touch=True,
                            is_mobile=True,
                            user_agent=_PHONE_USER_AGENT,
                            ignore_https_errors=True,
                        )
                        try:
                            page.set_default_timeout(20000)
                        except Exception:
                            pass
                        await page.goto(url, wait_until="load", timeout=20000)
                        await asyncio.sleep(1)
                        filename = "evidence_" + check + ".png"
                        path = os.path.join(out_dir, filename)
                        if check in _PLAIN_CHECKS:
                            await page.screenshot(path=path)
                            results[check] = {
                                "image": filename,
                                "marked": 0,
                                "caption": _caption(check, 0),
                            }
                        else:
                            marked_value = await page.evaluate(
                                _MARK_JS,
                                {"check": check, "dead": dead_links},
                            )
                            try:
                                marked = int(marked_value)
                            except Exception:
                                marked = 0
                            if marked > 0:
                                await page.screenshot(path=path)
                                results[check] = {
                                    "image": filename,
                                    "marked": marked,
                                    "caption": _caption(check, marked),
                                }
                    except Exception:
                        continue
                    finally:
                        if page is not None:
                            try:
                                await page.close()
                            except Exception:
                                pass
            finally:
                try:
                    await browser.close()
                except Exception:
                    pass
    except Exception:
        return results
    return results


def _run_capture(url, out_dir, checks, dead_links):
    try:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(_capture_async(url, out_dir, checks, dead_links))
        outcome = {}

        def runner():
            try:
                outcome["value"] = asyncio.run(_capture_async(url, out_dir, checks, dead_links))
            except Exception:
                outcome["value"] = {}

        thread = threading.Thread(target=runner)
        thread.start()
        thread.join()
        value = outcome.get("value")
        if isinstance(value, dict):
            return value
        return {}
    except Exception:
        return {}


def capture_evidence(url, out_dir, findings, dead_links):
    try:
        if not isinstance(url, str):
            return {}
        normalized_url = _with_scheme(url)
        if not normalized_url:
            return {}
        try:
            out_dir_str = os.fspath(out_dir)
        except Exception:
            out_dir_str = str(out_dir)
        if not isinstance(out_dir_str, str) or not out_dir_str:
            return {}
        checks = _collect_checks(findings)
        if not checks:
            return {}
        normalized_dead = []
        if isinstance(dead_links, list):
            for item in dead_links:
                try:
                    value = _with_scheme(item)
                    if value and value not in normalized_dead:
                        normalized_dead.append(value)
                except Exception:
                    continue
        try:
            os.makedirs(out_dir_str, exist_ok=True)
        except Exception:
            return {}
        result = _run_capture(normalized_url, out_dir_str, checks, normalized_dead)
        if not isinstance(result, dict):
            return {}
        return result
    except Exception:
        return {}
