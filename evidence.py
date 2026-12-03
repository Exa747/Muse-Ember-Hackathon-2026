import asyncio
import math
import os
import threading

from netguard import guard_async_context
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
  return markedEls.map((el) => {
    const r = el.getBoundingClientRect();
    return {x: r.left + window.scrollX, y: r.top + window.scrollY, width: r.width, height: r.height};
  });
}
"""

_DRAW_JS = """
(issues) => {
  const drawn = [];
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  issues.forEach((issue, idx) => {
    const box = issue.box;
    const left = box[0] / 100 * vw;
    const top = box[1] / 100 * vh;
    const width = box[2] / 100 * vw;
    const height = box[3] / 100 * vh;
    const el = document.createElement('div');
    el.style.cssText = 'position:absolute; left:' + left + 'px; top:' + top + 'px; width:' + width + 'px; height:' + height + 'px; border:3px solid red; box-sizing:border-box; z-index:2147483647; pointer-events:none;';
    try {
      document.body.appendChild(el);
    } catch (e) {
      document.documentElement.appendChild(el);
    }
    const label = document.createElement('div');
    label.textContent = String(idx + 1);
    label.style.cssText = 'position:absolute; left:' + left + 'px; top:' + top + 'px; background:red; color:white; font-weight:bold; font-size:12px; line-height:12px; padding:2px 4px; z-index:2147483647; pointer-events:none; border:1px solid white;';
    try {
      document.body.appendChild(label);
    } catch (e) {
      document.documentElement.appendChild(label);
    }
    drawn.push({x: left, y: top, width: width, height: height});
  });
  window.scrollTo(0, 0);
  return drawn;
}
"""

_SIZE_JS = """
() => ({
  width: Math.max(document.documentElement.scrollWidth, document.body ? document.body.scrollWidth : 0),
  height: Math.max(document.documentElement.scrollHeight, document.body ? document.body.scrollHeight : 0)
})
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
            return "How the page opens on a phone: the whole desktop layout shrunk to fit."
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


def _parse_boxes(value):
    boxes = []
    try:
        if not isinstance(value, list):
            return boxes
        for item in value:
            try:
                if isinstance(item, dict):
                    x = float(item.get("x", 0))
                    y = float(item.get("y", 0))
                    w = float(item.get("width", 0))
                    h = float(item.get("height", 0))
                elif isinstance(item, (list, tuple)) and len(item) >= 4:
                    x = float(item[0])
                    y = float(item[1])
                    w = float(item[2])
                    h = float(item[3])
                else:
                    continue
                boxes.append((x, y, w, h))
            except Exception:
                continue
        return boxes
    except Exception:
        return boxes


def _parse_visual_issues(visual_issues):
    parsed = []
    try:
        if not isinstance(visual_issues, list):
            return parsed
        for item in visual_issues:
            try:
                if not isinstance(item, dict):
                    continue
                box = item.get("box")
                if not isinstance(box, (list, tuple)) or len(box) != 4:
                    continue
                vals = []
                ok = True
                for v in box:
                    if isinstance(v, bool):
                        ok = False
                        break
                    if isinstance(v, int):
                        iv = v
                    elif isinstance(v, float) and v.is_integer():
                        iv = int(v)
                    else:
                        ok = False
                        break
                    if iv < 0 or iv > 100:
                        ok = False
                        break
                    vals.append(iv)
                if not ok:
                    continue
                what = item.get("what")
                if what is None:
                    what_text = ""
                elif isinstance(what, str):
                    what_text = what.strip()
                else:
                    what_text = str(what).strip()
                parsed.append({"what": what_text, "box": vals})
            except Exception:
                continue
        return parsed
    except Exception:
        return parsed


def _compute_crop(boxes, margin, page_w, page_h, cap_height=None):
    try:
        if not boxes:
            return None
        used = list(boxes)
        if cap_height is not None:
            try:
                top0 = min(b[1] for b in used)
                bottom0 = max(b[1] + b[3] for b in used)
                if (bottom0 - top0) + 2 * margin > cap_height:
                    used = used[:3]
            except Exception:
                pass
        left = min(b[0] for b in used) - margin
        top = min(b[1] for b in used) - margin
        right = max(b[0] + b[2] for b in used) + margin
        bottom = max(b[1] + b[3] for b in used) + margin
        if right - left < 320:
            cx = (left + right) / 2.0
            left = cx - 160
            right = cx + 160
        if bottom - top < 240:
            cy = (top + bottom) / 2.0
            top = cy - 120
            bottom = cy + 120
        try:
            pw = float(page_w)
        except Exception:
            pw = 0
        try:
            ph = float(page_h)
        except Exception:
            ph = 0
        if pw <= 0:
            pw = right
        if ph <= 0:
            ph = bottom
        if left < 0:
            right -= left
            left = 0
        if right > pw:
            left -= (right - pw)
            right = pw
        if left < 0:
            left = 0
        if top < 0:
            bottom -= top
            top = 0
        if bottom > ph:
            top -= (bottom - ph)
            bottom = ph
        if top < 0:
            top = 0
        left_i = int(math.floor(left))
        top_i = int(math.floor(top))
        right_i = int(math.ceil(right))
        bottom_i = int(math.ceil(bottom))
        if left_i < 0:
            left_i = 0
        if top_i < 0:
            top_i = 0
        if right_i > pw:
            right_i = int(pw)
        if bottom_i > ph:
            bottom_i = int(ph)
        width = right_i - left_i
        height = bottom_i - top_i
        if width <= 0 or height <= 0:
            return None
        return (left_i, top_i, width, height)
    except Exception:
        return None


async def _page_size(page):
    try:
        size = await page.evaluate(_SIZE_JS)
        if isinstance(size, dict):
            return (size.get("width"), size.get("height"))
        if isinstance(size, (list, tuple)) and len(size) >= 2:
            return (size[0], size[1])
    except Exception:
        pass
    return (None, None)


async def _screenshot_cropped(page, path, rect):
    left, top, width, height = rect
    try:
        await page.evaluate("(p) => { window.scrollTo(p[0], p[1]); }", [left, top])
    except Exception:
        pass
    try:
        await asyncio.sleep(0.2)
    except Exception:
        pass
    viewport_w = 390
    viewport_h = 844
    try:
        vs = page.viewport_size
        if isinstance(vs, dict):
            if vs.get("width"):
                viewport_w = int(vs.get("width"))
            if vs.get("height"):
                viewport_h = int(vs.get("height"))
    except Exception:
        pass
    if width <= viewport_w and height <= viewport_h:
        try:
            await page.screenshot(path=path, clip={"x": 0, "y": 0, "width": width, "height": height})
            return
        except Exception:
            pass
    else:
        try:
            await page.screenshot(path=path, full_page=True, clip={"x": left, "y": top, "width": width, "height": height})
            return
        except Exception:
            pass
        try:
            await page.screenshot(path=path, clip={"x": 0, "y": 0, "width": min(width, viewport_w), "height": min(height, viewport_h)})
            return
        except Exception:
            pass
    await page.screenshot(path=path)


async def _capture_async(url, out_dir, checks, dead_links, visual_issues=None):
    results = {}
    drawable_issues = _parse_visual_issues(visual_issues)[:3]
    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=True)
            try:
                for check in checks:
                    page = None
                    context = None
                    try:
                        context = await browser.new_context(
                            viewport={"width": 390, "height": 844},
                            device_scale_factor=2,
                            has_touch=True,
                            is_mobile=True,
                            user_agent=_PHONE_USER_AGENT,
                            ignore_https_errors=True,
                        )
                        await guard_async_context(context)
                        page = await context.new_page()
                        try:
                            page.set_default_timeout(20000)
                        except Exception:
                            pass
                        await page.goto(url, wait_until="load", timeout=20000)
                        await asyncio.sleep(1)
                        filename = "evidence_" + check + ".png"
                        path = os.path.join(out_dir, filename)
                        if check == "visual_glitch" and drawable_issues:
                            try:
                                await page.evaluate("() => { window.scrollTo(0, 0); }")
                            except Exception:
                                pass
                            drawn_value = await page.evaluate(_DRAW_JS, drawable_issues)
                            drawn_boxes = _parse_boxes(drawn_value)
                            if not drawn_boxes:
                                drawn_boxes = []
                                for issue in drawable_issues:
                                    b = issue.get("box")
                                    drawn_boxes.append((b[0] / 100.0 * 390, b[1] / 100.0 * 844, b[2] / 100.0 * 390, b[3] / 100.0 * 844))
                            page_w, page_h = await _page_size(page)
                            crop = _compute_crop(drawn_boxes, 40, page_w, page_h, None)
                            if crop is not None:
                                await _screenshot_cropped(page, path, crop)
                            else:
                                await page.screenshot(path=path)
                            caption = " ".join("%d. %s" % (idx + 1, issue.get("what", "")) for idx, issue in enumerate(drawable_issues))
                            results[check] = {
                                "image": filename,
                                "marked": len(drawable_issues),
                                "caption": caption,
                            }
                        elif check in _PLAIN_CHECKS:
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
                            boxes = _parse_boxes(marked_value)
                            marked = 0
                            if boxes:
                                marked = len(boxes)
                            else:
                                try:
                                    marked = int(marked_value)
                                except Exception:
                                    marked = 0
                            if marked > 0:
                                if boxes:
                                    page_w, page_h = await _page_size(page)
                                    crop = _compute_crop(boxes, 50, page_w, page_h, 900)
                                    if crop is not None:
                                        await _screenshot_cropped(page, path, crop)
                                    else:
                                        await page.screenshot(path=path)
                                else:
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
                        if context is not None:
                            try:
                                await context.close()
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


def _run_capture(url, out_dir, checks, dead_links, visual_issues=None):
    try:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(_capture_async(url, out_dir, checks, dead_links, visual_issues))
        outcome = {}

        def runner():
            try:
                outcome["value"] = asyncio.run(_capture_async(url, out_dir, checks, dead_links, visual_issues))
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


def capture_evidence(url, out_dir, findings, dead_links, visual_issues=None):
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
        result = _run_capture(normalized_url, out_dir_str, checks, normalized_dead, visual_issues)
        if not isinstance(result, dict):
            return {}
        return result
    except Exception:
        return {}
