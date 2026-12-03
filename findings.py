import math
import re

COST_TABLE = {
    "ssl_https": (50, 200),
    "ssl_cert": (50, 200),
    "mobile_viewport_meta": (100, 300),
    "mobile_overflow": (150, 600),
    "visual_glitch": (150, 600),
    "visual_quality": (300, 1200),
    "pagespeed_mobile": (200, 800),
    "quote_path": (100, 400),
    "dead_links": (50, 150),
    "small_text": (50, 200),
    "small_tap_targets": (50, 200),
    "images_alt": (30, 100),
}

REBUILD_LOW_USD = 1500
REBUILD_HIGH_USD = 5000

_PASSED_LABELS = {
    "ssl_https": "Secure connection (HTTPS)",
    "ssl_cert": "Valid SSL certificate",
    "mobile_viewport_meta": "Mobile viewport meta tag present",
    "mobile_overflow": "No horizontal overflow on phone screens",
    "visual_glitch": "No visual glitches on screen sizes",
    "visual_quality": "Visual quality is acceptable",
    "pagespeed_mobile": "Mobile PageSpeed score at least 90",
    "quote_path": "Quote path found",
    "dead_links": "No dead links",
    "small_text": "Text size is readable on phone screens",
    "small_tap_targets": "Tap targets are large enough on phone screens",
    "images_alt": "All images have alt text",
}

_CATEGORIES = {
    "ssl_https": "Security",
    "ssl_cert": "Security",
    "mobile_viewport_meta": "Mobile",
    "mobile_overflow": "Mobile",
    "visual_glitch": "Look and feel",
    "visual_quality": "Look and feel",
    "pagespeed_mobile": "Speed",
    "quote_path": "Getting in touch",
    "dead_links": "Links",
    "small_text": "Accessibility",
    "small_tap_targets": "Accessibility",
    "images_alt": "Accessibility",
}

_SEVERITY_ORDER = {"SUPER_HIGH": 0, "MEDIUM": 1, "LOW": 2}

_CHECKLIST_DEFS = [
    ("ssl_https", "Uses a secure connection (HTTPS)", "SUPER_HIGH"),
    ("ssl_cert", "Security certificate is valid", "SUPER_HIGH"),
    ("mobile_viewport_meta", "Tells phones how to scale the page", "SUPER_HIGH"),
    ("mobile_overflow", "No sideways scrolling on phones", "SUPER_HIGH"),
    ("visual_glitch", "Looks right at all six screen sizes", "SUPER_HIGH"),
    ("visual_quality", "Design quality is professional", "MEDIUM"),
    ("pagespeed_mobile", "Fast on phones (speed score 90 or more)", "MEDIUM"),
    ("quote_path", "Has a clear way to get in touch", "MEDIUM"),
    ("dead_links", "No dead links", "LOW"),
    ("small_text", "Text is large enough on phones", "LOW"),
    ("small_tap_targets", "Buttons and links are large enough to tap", "LOW"),
    ("images_alt", "Images have descriptions", "LOW"),
]


def build_findings(facts):
    try:
        return _build_findings_impl(facts)
    except Exception:
        try:
            return {
                "findings": [],
                "passed": [],
                "not_checked": [
                    {"check": "ssl", "reason": "SSL data is missing."},
                    {"check": "links", "reason": "Links data is missing."},
                    {"check": "pagespeed_mobile", "reason": "PageSpeed data is missing."},
                    {"check": "render", "reason": "Render data is missing."},
                    {"check": "visual", "reason": "No visual data is available."},
                ],
                "checklist": _fallback_checklist(),
                "repair_total_low_usd": 0,
                "repair_total_high_usd": 0,
                "rebuild_low_usd": REBUILD_LOW_USD,
                "rebuild_high_usd": REBUILD_HIGH_USD,
                "recommendation": "repair",
                "recommendation_reason": "Nothing needs repair, so repair is recommended.",
            }
        except Exception:
            return {
                "findings": [],
                "passed": [],
                "not_checked": [],
                "checklist": _fallback_checklist(),
                "repair_total_low_usd": 0,
                "repair_total_high_usd": 0,
                "rebuild_low_usd": 1500,
                "rebuild_high_usd": 5000,
                "recommendation": "repair",
                "recommendation_reason": "Nothing needs repair, so repair is recommended.",
            }


def _is_number(value):
    try:
        return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))
    except Exception:
        return False


def _as_int(value, default=0):
    try:
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, (int, float)) and math.isfinite(float(value)):
            return int(value)
        return default
    except Exception:
        return default


def _format_money(value):
    try:
        return "$" + format(_as_int(value, 0), ",d")
    except Exception:
        return "$0"


def _clean_screen_names(text):
    try:
        result = str(text)

        def _kind_label(kind_raw, width):
            kind = str(kind_raw).lower()
            mapping = {
                "mobile": "phone",
                "iphone": "phone",
                "android": "phone",
                "laptop": "desktop",
                "computer": "desktop",
                "ipad": "tablet",
            }
            kind = mapping.get(kind, kind)
            return "the " + str(width) + " pixel " + kind

        result = re.sub(
            r"\b([A-Za-z]+)[_\- ](\d+)\s*x\s*\d+\b",
            lambda m: _kind_label(m.group(1), m.group(2)),
            result,
        )
        result = re.sub(
            r"\b(\d+)\s*x\s*\d+[_\- ]([A-Za-z]+)\b",
            lambda m: _kind_label(m.group(2), m.group(1)),
            result,
        )
        result = re.sub(
            r"\b(phone|mobile|desktop|tablet|laptop)(\d+)\s*x\s*\d+\b",
            lambda m: _kind_label(m.group(1), m.group(2)),
            result,
        )
        result = re.sub(
            r"\b(\d+)\s*x\s*\d+\b",
            lambda m: "the " + m.group(1) + " pixel screen",
            result,
        )
        return result
    except Exception:
        return str(text)


def _plain_screen_label(raw):
    try:
        cleaned = _clean_screen_names(str(raw))
        if "_" in cleaned:
            cleaned = cleaned.replace("_", " ")
        return cleaned
    except Exception:
        return "a screen size"


def _bot_wall_reason(data):
    try:
        if not isinstance(data, dict):
            return None
        bot_wall = data.get("bot_wall")
        if not isinstance(bot_wall, dict):
            return None
        if bot_wall.get("detected") is not True:
            return None
        reason = bot_wall.get("reason")
        if reason is None or str(reason) == "":
            reason_text = "unknown reason"
        else:
            reason_text = str(reason)
        return "a bot wall or human check blocked the page: " + reason_text
    except Exception:
        return None


def _fallback_checklist():
    reasons = {
        "ssl_https": "SSL data is missing.",
        "ssl_cert": "SSL data is missing.",
        "mobile_viewport_meta": "Render data is missing.",
        "mobile_overflow": "Render data is missing.",
        "visual_glitch": "No visual data is available.",
        "visual_quality": "No visual data is available.",
        "pagespeed_mobile": "PageSpeed data is missing.",
        "quote_path": "Not checked.",
        "dead_links": "Links data is missing.",
        "small_text": "Render data is missing.",
        "small_tap_targets": "Render data is missing.",
        "images_alt": "Render data is missing.",
    }
    entries = []
    for check, label, severity in _CHECKLIST_DEFS:
        entries.append(
            {
                "label": label,
                "status": "not_checked",
                "measured": reasons.get(check, "Not checked."),
                "severity": severity,
                "category": _CATEGORIES.get(check, "Accessibility"),
            }
        )
    return entries


def _build_checklist(data, findings, passed, not_checked):
    try:
        data_safe = data if isinstance(data, dict) else {}
        finding_checks = set()
        try:
            for finding in findings:
                if isinstance(finding, dict):
                    finding_checks.add(finding.get("check"))
        except Exception:
            pass
        passed_checks = set()
        try:
            for check, label in _PASSED_LABELS.items():
                if label in passed:
                    passed_checks.add(check)
        except Exception:
            pass
        nc_reasons = {}
        try:
            for item in not_checked:
                if isinstance(item, dict) and item.get("check") not in nc_reasons:
                    nc_reasons[item.get("check")] = str(item.get("reason"))
        except Exception:
            pass

        def nc_reason(name, fallback):
            try:
                value = nc_reasons.get(name)
                if value:
                    return value
            except Exception:
                pass
            return fallback

        bot_reason = _bot_wall_reason(data_safe)
        measured_map = {}
        for check, label, severity in _CHECKLIST_DEFS:
            measured_map[check] = "Not checked."

        # SSL measured.
        try:
            ssl = data_safe.get("ssl")
            if isinstance(ssl, dict) and ssl.get("error") is None and isinstance(ssl.get("https"), bool):
                https = ssl.get("https")
                redirects = _as_int(ssl.get("redirects"), 0)
                if https:
                    measured_map["ssl_https"] = "HTTPS used with " + str(redirects) + " redirect(s) observed"
                else:
                    measured_map["ssl_https"] = "HTTPS not used with " + str(redirects) + " redirect(s) observed"
                if https is False:
                    measured_map["ssl_cert"] = "Not checked because HTTPS is not used."
                elif isinstance(ssl.get("cert_valid"), bool):
                    if ssl.get("cert_valid"):
                        measured_map["ssl_cert"] = "certificate valid with " + str(redirects) + " redirect(s) observed"
                    else:
                        measured_map["ssl_cert"] = "certificate invalid with " + str(redirects) + " redirect(s) observed"
                else:
                    measured_map["ssl_cert"] = nc_reason("ssl", "SSL data is missing.")
            else:
                reason = nc_reason("ssl", "SSL data is missing.")
                measured_map["ssl_https"] = reason
                measured_map["ssl_cert"] = reason
        except Exception:
            reason = nc_reason("ssl", "SSL data is missing.")
            measured_map["ssl_https"] = reason
            measured_map["ssl_cert"] = reason

        # Links measured.
        try:
            links = data_safe.get("links")
            if isinstance(links, dict) and links.get("error") is None and isinstance(links.get("dead"), list):
                measured_map["dead_links"] = str(len(links.get("dead"))) + " of " + str(_as_int(links.get("checked"), 0)) + " links dead"
            else:
                measured_map["dead_links"] = nc_reason("links", "Links data is missing.")
        except Exception:
            measured_map["dead_links"] = nc_reason("links", "Links data is missing.")

        # PageSpeed measured.
        try:
            pagespeed = data_safe.get("pagespeed_mobile")
            if isinstance(pagespeed, dict) and pagespeed.get("error") is None and _is_number(pagespeed.get("score")):
                score = pagespeed.get("score")
                score_text = str(int(score)) if float(score).is_integer() else str(score)
                measured_map["pagespeed_mobile"] = "score " + score_text + " of 100"
            else:
                measured_map["pagespeed_mobile"] = nc_reason("pagespeed_mobile", "PageSpeed data is missing.")
        except Exception:
            measured_map["pagespeed_mobile"] = nc_reason("pagespeed_mobile", "PageSpeed data is missing.")

        # Render measured.
        try:
            render = data_safe.get("render")
            if isinstance(render, dict) and render.get("error") is None:
                viewport_meta = render.get("viewport_meta")
                if isinstance(viewport_meta, bool):
                    if viewport_meta is False:
                        base_font = render.get("base_font_px")
                        if _is_number(base_font):
                            base_text = str(int(base_font)) if float(base_font).is_integer() else str(base_font)
                        else:
                            base_text = "0"
                        measured_map["mobile_viewport_meta"] = "viewport meta tag missing with base font size " + base_text + " px"
                    else:
                        base_font = render.get("base_font_px")
                        if _is_number(base_font):
                            base_text = str(int(base_font)) if float(base_font).is_integer() else str(base_font)
                            measured_map["mobile_viewport_meta"] = "viewport meta tag present with base font size " + base_text + " px"
                        else:
                            measured_map["mobile_viewport_meta"] = "viewport meta tag present"
                else:
                    measured_map["mobile_viewport_meta"] = nc_reason("render", "Render data is missing.")
                phone_viewports = []
                viewports = render.get("viewports")
                if isinstance(viewports, list):
                    for viewport in viewports:
                        try:
                            if not isinstance(viewport, dict):
                                continue
                            if viewport.get("error") is not None:
                                continue
                            if viewport.get("kind") == "phone":
                                phone_viewports.append(viewport)
                        except Exception:
                            continue
                if phone_viewports:
                    overflow_count = 0
                    max_wide = 0
                    max_small_text = 0
                    max_small_tap = 0
                    small_text_count = 0
                    small_tap_count = 0
                    for viewport in phone_viewports:
                        try:
                            if viewport.get("horizontal_overflow") is True:
                                overflow_count += 1
                            wide = _as_int(viewport.get("wide_elements"), 0)
                            if wide > max_wide:
                                max_wide = wide
                            small_text = _as_int(viewport.get("small_text_elements"), 0)
                            if small_text > 5:
                                small_text_count += 1
                            if small_text > max_small_text:
                                max_small_text = small_text
                            small_tap = _as_int(viewport.get("small_tap_targets"), 0)
                            if small_tap > 5:
                                small_tap_count += 1
                            if small_tap > max_small_tap:
                                max_small_tap = small_tap
                        except Exception:
                            continue
                    measured_map["mobile_overflow"] = str(overflow_count) + " of " + str(len(phone_viewports)) + " phone sizes overflow"
                    measured_map["small_text"] = str(small_text_count) + " of " + str(len(phone_viewports)) + " phone sizes have small text above the limit, up to " + str(max_small_text) + " small text element(s)"
                    measured_map["small_tap_targets"] = str(small_tap_count) + " of " + str(len(phone_viewports)) + " phone sizes have small tap targets above the limit, up to " + str(max_small_tap) + " small tap target(s)"
                else:
                    reason = nc_reason("render", "No phone viewport data is available.")
                    measured_map["mobile_overflow"] = reason
                    measured_map["small_text"] = reason
                    measured_map["small_tap_targets"] = reason
                images_without_alt = render.get("images_without_alt")
                if _is_number(images_without_alt):
                    measured_map["images_alt"] = str(_as_int(images_without_alt, 0)) + " of " + str(_as_int(render.get("images_total"), 0)) + " images missing alt text"
                else:
                    measured_map["images_alt"] = nc_reason("render", "Render data is missing.")
            else:
                reason = nc_reason("render", "Render data is missing.")
                measured_map["mobile_viewport_meta"] = reason
                measured_map["mobile_overflow"] = reason
                measured_map["small_text"] = reason
                measured_map["small_tap_targets"] = reason
                measured_map["images_alt"] = reason
        except Exception:
            reason = nc_reason("render", "Render data is missing.")
            measured_map["mobile_viewport_meta"] = reason
            measured_map["mobile_overflow"] = reason
            measured_map["small_text"] = reason
            measured_map["small_tap_targets"] = reason
            measured_map["images_alt"] = reason

        # Visual measured.
        try:
            if bot_reason is not None:
                measured_map["visual_glitch"] = bot_reason
                measured_map["visual_quality"] = bot_reason
            else:
                visual = data_safe.get("visual")
                visual_ok = []
                if isinstance(visual, list):
                    for item in visual:
                        try:
                            if isinstance(item, dict) and item.get("ok") is True:
                                visual_ok.append(item)
                        except Exception:
                            continue
                if not visual_ok:
                    reason = nc_reason("visual", "No visual data is available.")
                    measured_map["visual_glitch"] = reason
                    measured_map["visual_quality"] = reason
                else:
                    broken = []
                    for item in visual_ok:
                        try:
                            if item.get("looks_broken") is True:
                                broken.append(item)
                        except Exception:
                            continue
                    measured_map["visual_glitch"] = str(len(broken)) + " of " + str(len(visual_ok)) + " screen sizes look broken"
                    if broken:
                        measured_map["visual_quality"] = "Not checked because screen sizes look broken."
                    else:
                        scores = []
                        for item in visual_ok:
                            try:
                                score = item.get("quality_score")
                                if _is_number(score):
                                    scores.append(float(score))
                            except Exception:
                                continue
                        if scores:
                            average = sum(scores) / float(len(scores))
                            measured_map["visual_quality"] = "average quality " + format(round(average, 1), ".1f") + " of 10 across " + str(len(visual_ok)) + " screen sizes"
                        else:
                            measured_map["visual_quality"] = "No visual quality scores available."
        except Exception:
            reason = nc_reason("visual", "No visual data is available.")
            measured_map["visual_glitch"] = reason
            measured_map["visual_quality"] = reason

        # Quote path measured.
        try:
            quote_path = data_safe.get("quote_path")
            if isinstance(quote_path, dict) and quote_path.get("error") is None and isinstance(quote_path.get("found"), bool):
                if quote_path.get("found") is False:
                    signals = quote_path.get("signals")
                    signals_count = len(signals) if isinstance(signals, list) else 0
                    measured_map["quote_path"] = "0 quote paths found from " + str(signals_count) + " signal(s)"
                else:
                    measured_map["quote_path"] = "quote path found"
            else:
                measured_map["quote_path"] = "Quote path data is missing."
        except Exception:
            measured_map["quote_path"] = "Quote path data is missing."

        entries = []
        for check, label, severity in _CHECKLIST_DEFS:
            if check in finding_checks:
                status = "fail"
            elif check in passed_checks:
                status = "pass"
            else:
                status = "not_checked"
            if bot_reason is not None and check in ("visual_glitch", "visual_quality"):
                status = "not_checked"
            entries.append(
                {
                    "label": label,
                    "status": status,
                    "measured": _clean_screen_names(str(measured_map.get(check, "Not checked."))),
                    "severity": severity,
                    "category": _CATEGORIES.get(check, "Accessibility"),
                }
            )
        return entries
    except Exception:
        return _fallback_checklist()


def _build_findings_impl(facts):
    findings = []
    passed = []
    not_checked = []

    def _proof_value(item):
        try:
            if isinstance(item, dict):
                for key in ("name", "title", "what", "signal", "value", "url", "issue", "text"):
                    if item.get(key) is not None:
                        return str(item.get(key))
            return str(item)
        except Exception:
            return ""

    def add_finding(check, severity, fact, proof=None):
        try:
            low, high = COST_TABLE[check]
            clean_fact = str(fact)
            clean_fact = clean_fact.replace("SUPER_HIGH", "critical")
            clean_fact = clean_fact.replace("MEDIUM", "important")
            clean_fact = clean_fact.replace("LOW", "minor")
            clean_fact = _clean_screen_names(clean_fact)
            proof_list = []
            try:
                if isinstance(proof, list):
                    for item in proof:
                        if len(proof_list) >= 6:
                            break
                        try:
                            text = str(item).replace("\n", " ").replace("\r", " ").strip()
                            if text:
                                proof_list.append(text[:200])
                        except Exception:
                            continue
            except Exception:
                proof_list = []
            findings.append(
                {
                    "check": check,
                    "severity": severity,
                    "fact": clean_fact,
                    "cost_low_usd": int(low),
                    "cost_high_usd": int(high),
                    "category": _CATEGORIES.get(check, "Accessibility"),
                    "proof": proof_list,
                }
            )
        except Exception:
            pass

    def add_passed(check):
        try:
            label = _PASSED_LABELS.get(check)
            if label is not None and label not in passed:
                passed.append(label)
        except Exception:
            pass

    def add_not_checked(check, reason):
        try:
            for item in not_checked:
                if item.get("check") == check:
                    return
            not_checked.append({"check": check, "reason": reason})
        except Exception:
            pass

    try:
        data = facts if isinstance(facts, dict) else {}
    except Exception:
        data = {}

    # SSL section.
    try:
        ssl = data.get("ssl")
        if not isinstance(ssl, dict):
            add_not_checked("ssl", "SSL data is missing.")
        elif ssl.get("error") is not None:
            add_not_checked("ssl", "SSL check failed: " + str(ssl.get("error")) + ".")
        else:
            https = ssl.get("https")
            if not isinstance(https, bool):
                add_not_checked("ssl", "SSL data is missing.")
            else:
                redirects = _as_int(ssl.get("redirects"), 0)
                if https is False:
                    add_finding(
                        "ssl_https",
                        "SUPER_HIGH",
                        "The site does not use HTTPS with " + str(redirects) + " redirect(s) observed.",
                        proof=["https: false", "redirects: " + str(redirects)],
                    )
                else:
                    add_passed("ssl_https")
                    cert_valid = ssl.get("cert_valid")
                    if isinstance(cert_valid, bool):
                        if cert_valid is False:
                            add_finding(
                                "ssl_cert",
                                "SUPER_HIGH",
                                "The SSL certificate is not valid with " + str(redirects) + " redirect(s) observed.",
                                proof=["cert_valid: false", "redirects: " + str(redirects)],
                            )
                        else:
                            add_passed("ssl_cert")
    except Exception:
        add_not_checked("ssl", "SSL data is missing.")

    # Links section.
    try:
        links = data.get("links")
        if not isinstance(links, dict):
            add_not_checked("links", "Links data is missing.")
        elif links.get("error") is not None:
            add_not_checked("links", "Links check failed: " + str(links.get("error")) + ".")
        else:
            dead = links.get("dead")
            if not isinstance(dead, list):
                add_not_checked("links", "Links data is missing.")
            else:
                checked = _as_int(links.get("checked"), 0)
                if len(dead) >= 1:
                    urls = []
                    for item in dead[:3]:
                        try:
                            if isinstance(item, dict):
                                url = item.get("url")
                                if url is not None:
                                    urls.append(str(url))
                            elif item is not None:
                                urls.append(str(item))
                        except Exception:
                            pass
                    urls_text = ", ".join(urls) if urls else "no URLs listed"
                    proof = ["links checked: " + str(checked)]
                    try:
                        for item in dead:
                            if len(proof) >= 6:
                                break
                            try:
                                if isinstance(item, dict):
                                    url = item.get("url")
                                    if url is None:
                                        url = item.get("href")
                                    if url is None:
                                        url = item.get("link")
                                    if url is None:
                                        continue
                                    status = None
                                    for key in ("status", "status_code", "code", "http_status", "statusCode"):
                                        if item.get(key) is not None:
                                            status = item.get(key)
                                            break
                                    text = "dead link: " + str(url)
                                    if status is not None:
                                        text = text + " (" + str(status) + ")"
                                    proof.append(text)
                                elif item is not None:
                                    proof.append("dead link: " + str(item))
                            except Exception:
                                continue
                    except Exception:
                        pass
                    add_finding(
                        "dead_links",
                        "LOW",
                        str(len(dead))
                        + " dead link(s) found out of "
                        + str(checked)
                        + " link(s) checked, including "
                        + urls_text
                        + ".",
                        proof=proof,
                    )
                else:
                    add_passed("dead_links")
    except Exception:
        add_not_checked("links", "Links data is missing.")

    # PageSpeed section.
    try:
        pagespeed = data.get("pagespeed_mobile")
        if not isinstance(pagespeed, dict):
            add_not_checked("pagespeed_mobile", "PageSpeed data is missing.")
        elif pagespeed.get("error") is not None:
            add_not_checked("pagespeed_mobile", "PageSpeed check failed: " + str(pagespeed.get("error")) + ".")
        else:
            score = pagespeed.get("score")
            if not _is_number(score):
                add_not_checked("pagespeed_mobile", "PageSpeed score is missing.")
            elif float(score) < 90:
                issues = pagespeed.get("top_issues")
                issue_texts = []
                if isinstance(issues, list):
                    for item in issues:
                        if item is not None:
                            issue_texts.append(str(item))
                issues_text = ", ".join(issue_texts) if issue_texts else "no top issues listed"
                score_text = str(int(score)) if float(score).is_integer() else str(score)
                proof = ["score: " + score_text]
                try:
                    if isinstance(issues, list):
                        for item in issues:
                            if len(proof) >= 6:
                                break
                            if item is None:
                                continue
                            value = _proof_value(item)
                            if value:
                                proof.append("top issue: " + value)
                except Exception:
                    pass
                add_finding(
                    "pagespeed_mobile",
                    "MEDIUM",
                    "Mobile PageSpeed score is "
                    + score_text
                    + " out of 100 with top issues: "
                    + issues_text
                    + ".",
                    proof=proof,
                )
            else:
                add_passed("pagespeed_mobile")
    except Exception:
        add_not_checked("pagespeed_mobile", "PageSpeed data is missing.")

    # Render section.
    phone_viewports = []
    try:
        render = data.get("render")
        if not isinstance(render, dict):
            add_not_checked("render", "Render data is missing.")
        elif render.get("error") is not None:
            add_not_checked("render", "Render check failed: " + str(render.get("error")) + ".")
        else:
            viewport_meta = render.get("viewport_meta")
            if isinstance(viewport_meta, bool):
                if viewport_meta is False:
                    base_font = render.get("base_font_px")
                    if _is_number(base_font):
                        base_text = str(int(base_font)) if float(base_font).is_integer() else str(base_font)
                    else:
                        base_text = "0"
                    add_finding(
                        "mobile_viewport_meta",
                        "SUPER_HIGH",
                        "The mobile viewport meta tag is missing with 0 found and a base font size of "
                        + base_text
                        + " px.",
                        proof=["viewport_meta: false", "base font size: " + base_text + " px"],
                    )
                else:
                    add_passed("mobile_viewport_meta")

            viewports = render.get("viewports")
            if isinstance(viewports, list):
                for viewport in viewports:
                    try:
                        if not isinstance(viewport, dict):
                            continue
                        if viewport.get("error") is not None:
                            continue
                        if viewport.get("kind") == "phone":
                            phone_viewports.append(viewport)
                    except Exception:
                        continue

            if phone_viewports:
                overflow_viewports = []
                max_wide = 0
                max_small_text = 0
                max_small_tap = 0
                small_text_count = 0
                small_tap_count = 0
                for viewport in phone_viewports:
                    try:
                        if viewport.get("horizontal_overflow") is True:
                            overflow_viewports.append(viewport)
                        wide = _as_int(viewport.get("wide_elements"), 0)
                        if wide > max_wide:
                            max_wide = wide
                        small_text = _as_int(viewport.get("small_text_elements"), 0)
                        if small_text > 5:
                            small_text_count += 1
                        if small_text > max_small_text:
                            max_small_text = small_text
                        small_tap = _as_int(viewport.get("small_tap_targets"), 0)
                        if small_tap > 5:
                            small_tap_count += 1
                        if small_tap > max_small_tap:
                            max_small_tap = small_tap
                    except Exception:
                        continue

                if overflow_viewports:
                    proof = [
                        "phones with sideways scrolling: " + str(len(overflow_viewports)) + " of " + str(len(phone_viewports)),
                        "wide elements: up to " + str(max_wide),
                    ]
                    try:
                        for viewport in overflow_viewports:
                            if len(proof) >= 6:
                                break
                            try:
                                name = viewport.get("name")
                                if name is not None:
                                    proof.append("overflow screen: " + str(name))
                            except Exception:
                                continue
                    except Exception:
                        pass
                    add_finding(
                        "mobile_overflow",
                        "SUPER_HIGH",
                        str(len(overflow_viewports))
                        + " of "
                        + str(len(phone_viewports))
                        + " phone screen size(s) have horizontal overflow with up to "
                        + str(max_wide)
                        + " wide element(s).",
                        proof=proof,
                    )
                else:
                    add_passed("mobile_overflow")

                if small_text_count >= 1:
                    add_finding(
                        "small_text",
                        "LOW",
                        str(small_text_count)
                        + " phone screen size(s) have up to "
                        + str(max_small_text)
                        + " small text element(s), above the limit of 5.",
                        proof=[
                            "phones with small text: " + str(small_text_count) + " of " + str(len(phone_viewports)),
                            "small text elements: up to " + str(max_small_text),
                            "small text limit: 5",
                        ],
                    )
                else:
                    add_passed("small_text")

                if small_tap_count >= 1:
                    add_finding(
                        "small_tap_targets",
                        "LOW",
                        str(small_tap_count)
                        + " phone screen size(s) have up to "
                        + str(max_small_tap)
                        + " small tap target(s), above the limit of 5.",
                        proof=[
                            "phones with small tap targets: " + str(small_tap_count) + " of " + str(len(phone_viewports)),
                            "small tap targets: up to " + str(max_small_tap),
                            "small tap target limit: 5",
                        ],
                    )
                else:
                    add_passed("small_tap_targets")

            images_without_alt = render.get("images_without_alt")
            if _is_number(images_without_alt):
                if float(images_without_alt) > 0:
                    images_total = _as_int(render.get("images_total"), 0)
                    add_finding(
                        "images_alt",
                        "LOW",
                        str(_as_int(images_without_alt, 0))
                        + " of "
                        + str(images_total)
                        + " image(s) are missing alt text.",
                        proof=["images missing alt text: " + str(_as_int(images_without_alt, 0)) + " of " + str(images_total)],
                    )
                else:
                    add_passed("images_alt")
    except Exception:
        add_not_checked("render", "Render data is missing.")

    # Visual section.
    try:
        visual = data.get("visual")
        visual_ok = []
        if isinstance(visual, list):
            for item in visual:
                try:
                    if isinstance(item, dict) and item.get("ok") is True:
                        visual_ok.append(item)
                except Exception:
                    continue
        bot_reason_visual = _bot_wall_reason(data)
        if bot_reason_visual is not None:
            add_not_checked("visual", bot_reason_visual)
        elif not visual_ok:
            add_not_checked("visual", "No visual data is available.")
        else:
            broken = []
            for item in visual_ok:
                try:
                    if item.get("looks_broken") is True:
                        broken.append(item)
                except Exception:
                    continue
            has_glitch = False
            if broken:
                has_glitch = True
                names = []
                whats = []
                for item in broken:
                    try:
                        name = item.get("name")
                        if name is not None:
                            names.append(_plain_screen_label(str(name)))
                        issues = item.get("issues")
                        if isinstance(issues, list):
                            for issue in issues:
                                if len(whats) >= 3:
                                    break
                                if isinstance(issue, dict) and issue.get("what") is not None:
                                    whats.append(str(issue.get("what")))
                        if len(whats) >= 3:
                            pass
                    except Exception:
                        continue
                names_text = ", ".join(names) if names else "unknown screen size"
                whats_text = ", ".join(whats[:3]) if whats else "no issue details listed"
                proof = ["broken screens: " + str(len(broken)) + " of " + str(len(visual_ok))]
                try:
                    for item in broken:
                        if len(proof) >= 6:
                            break
                        try:
                            name = item.get("name")
                            if name is not None:
                                proof.append("broken screen: " + str(name))
                                if len(proof) >= 6:
                                    break
                            issues = item.get("issues")
                            if isinstance(issues, list):
                                for issue in issues:
                                    if len(proof) >= 6:
                                        break
                                    value = _proof_value(issue)
                                    if value:
                                        proof.append("issue: " + value)
                        except Exception:
                            continue
                except Exception:
                    pass
                add_finding(
                    "visual_glitch",
                    "SUPER_HIGH",
                    str(len(broken))
                    + " screen size(s) look broken: "
                    + names_text
                    + ", with issues including "
                    + whats_text
                    + ".",
                    proof=proof,
                )
            else:
                add_passed("visual_glitch")

            if not has_glitch:
                scores = []
                for item in visual_ok:
                    try:
                        score = item.get("quality_score")
                        if _is_number(score):
                            scores.append(float(score))
                    except Exception:
                        continue
                if scores:
                    average = sum(scores) / float(len(scores))
                    if average < 6:
                        proof = [
                            "average quality: " + format(round(average, 1), ".1f") + " of 10",
                            "screen sizes checked: " + str(len(visual_ok)),
                        ]
                        try:
                            for value in scores:
                                if len(proof) >= 6:
                                    break
                                text = str(int(value)) if float(value).is_integer() else str(value)
                                proof.append("quality score: " + text)
                        except Exception:
                            pass
                        add_finding(
                            "visual_quality",
                            "MEDIUM",
                            "Average visual quality is "
                            + format(round(average, 1), ".1f")
                            + " out of 10 across "
                            + str(len(visual_ok))
                            + " screen size(s).",
                            proof=proof,
                        )
                    else:
                        add_passed("visual_quality")
    except Exception:
        add_not_checked("visual", "No visual data is available.")

    # Quote path section.
    try:
        quote_path = data.get("quote_path")
        if not isinstance(quote_path, dict):
            add_not_checked("quote_path", "Quote path data is missing.")
        elif quote_path.get("error") is not None:
            add_not_checked("quote_path", "Quote path check failed: " + str(quote_path.get("error")) + ".")
        else:
            found = quote_path.get("found")
            if isinstance(found, bool):
                if found is False:
                    signals = quote_path.get("signals")
                    signals_count = len(signals) if isinstance(signals, list) else 0
                    proof = ["quote paths found: 0", "signals checked: " + str(signals_count)]
                    try:
                        if isinstance(signals, list):
                            for item in signals:
                                if len(proof) >= 6:
                                    break
                                if item is None:
                                    continue
                                value = _proof_value(item)
                                if value:
                                    proof.append("signal: " + value)
                    except Exception:
                        pass
                    add_finding(
                        "quote_path",
                        "MEDIUM",
                        "The quote path check found 0 quote paths from "
                        + str(signals_count)
                        + " signal(s).",
                        proof=proof,
                    )
                else:
                    add_passed("quote_path")
    except Exception:
        pass

    try:
        findings.sort(key=lambda item: _SEVERITY_ORDER.get(item.get("severity"), 99))
    except Exception:
        pass

    repair_total_low_usd = 0
    repair_total_high_usd = 0
    super_high_count = 0
    try:
        for finding in findings:
            repair_total_low_usd += _as_int(finding.get("cost_low_usd"), 0)
            repair_total_high_usd += _as_int(finding.get("cost_high_usd"), 0)
            if finding.get("severity") == "SUPER_HIGH":
                super_high_count += 1
    except Exception:
        pass

    try:
        if repair_total_low_usd >= REBUILD_LOW_USD:
            recommendation = "rebuild"
        else:
            recommendation = "repair"
    except Exception:
        recommendation = "repair"

    try:
        if not findings:
            if not_checked:
                check_suffix = "s" if len(not_checked) != 1 else ""
                recommendation_reason = (
                    "No problems were found in what could be checked, but "
                    + str(len(not_checked))
                    + " check"
                    + check_suffix
                    + " could not be run, so repair is recommended."
                )
            else:
                recommendation_reason = "Nothing needs repair, so repair is recommended."
        elif recommendation == "rebuild":
            recommendation_reason = (
                "Rebuild is recommended because fixing everything costs about "
                + _format_money(repair_total_low_usd)
                + " to "
                + _format_money(repair_total_high_usd)
                + ", which is more than a rebuild at "
                + _format_money(REBUILD_LOW_USD)
                + " to "
                + _format_money(REBUILD_HIGH_USD)
                + "."
            )
        else:
            recommendation_reason = (
                "Repair is recommended because fixing everything costs about "
                + _format_money(repair_total_low_usd)
                + " to "
                + _format_money(repair_total_high_usd)
                + ", which is less than a rebuild at "
                + _format_money(REBUILD_LOW_USD)
                + " to "
                + _format_money(REBUILD_HIGH_USD)
                + "."
            )
    except Exception:
        recommendation_reason = "Nothing needs repair, so repair is recommended."
    try:
        recommendation_reason = _clean_screen_names(recommendation_reason)
    except Exception:
        pass

    try:
        bot_reason = _bot_wall_reason(data)
        if bot_reason is not None:
            replaced = False
            for item in not_checked:
                try:
                    if item.get("check") == "visual":
                        item["reason"] = bot_reason
                        replaced = True
                        break
                except Exception:
                    continue
            if not replaced:
                not_checked.append({"check": "visual", "reason": bot_reason})
    except Exception:
        pass

    try:
        checklist = _build_checklist(data, findings, passed, not_checked)
    except Exception:
        checklist = _fallback_checklist()

    return {
        "findings": findings,
        "passed": passed,
        "not_checked": not_checked,
        "checklist": checklist,
        "repair_total_low_usd": int(repair_total_low_usd),
        "repair_total_high_usd": int(repair_total_high_usd),
        "rebuild_low_usd": REBUILD_LOW_USD,
        "rebuild_high_usd": REBUILD_HIGH_USD,
        "recommendation": recommendation,
        "recommendation_reason": recommendation_reason,
    }
