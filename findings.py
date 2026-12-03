import math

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

_SEVERITY_ORDER = {"SUPER_HIGH": 0, "MEDIUM": 1, "LOW": 2}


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
                "repair_total_low_usd": 0,
                "repair_total_high_usd": 0,
                "rebuild_low_usd": REBUILD_LOW_USD,
                "rebuild_high_usd": REBUILD_HIGH_USD,
                "recommendation": "repair",
                "recommendation_reason": "Repair cost starts at $0 to $0 with 0 critical findings, so repair is recommended.",
            }
        except Exception:
            return {
                "findings": [],
                "passed": [],
                "not_checked": [],
                "repair_total_low_usd": 0,
                "repair_total_high_usd": 0,
                "rebuild_low_usd": 1500,
                "rebuild_high_usd": 5000,
                "recommendation": "repair",
                "recommendation_reason": "Repair cost starts at $0 to $0 with 0 critical findings, so repair is recommended.",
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


def _build_findings_impl(facts):
    findings = []
    passed = []
    not_checked = []

    def add_finding(check, severity, fact):
        try:
            low, high = COST_TABLE[check]
            clean_fact = str(fact)
            clean_fact = clean_fact.replace("SUPER_HIGH", "critical")
            clean_fact = clean_fact.replace("MEDIUM", "important")
            clean_fact = clean_fact.replace("LOW", "minor")
            findings.append(
                {
                    "check": check,
                    "severity": severity,
                    "fact": clean_fact,
                    "cost_low_usd": int(low),
                    "cost_high_usd": int(high),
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
                    add_finding(
                        "dead_links",
                        "LOW",
                        str(len(dead))
                        + " dead link(s) found out of "
                        + str(checked)
                        + " link(s) checked, including "
                        + urls_text
                        + ".",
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
                add_finding(
                    "pagespeed_mobile",
                    "MEDIUM",
                    "Mobile PageSpeed score is "
                    + score_text
                    + " out of 100 with top issues: "
                    + issues_text
                    + ".",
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
                    add_finding(
                        "mobile_overflow",
                        "SUPER_HIGH",
                        str(len(overflow_viewports))
                        + " of "
                        + str(len(phone_viewports))
                        + " phone screen size(s) have horizontal overflow with up to "
                        + str(max_wide)
                        + " wide element(s).",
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
        if not visual_ok:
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
                            names.append(str(name))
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
                add_finding(
                    "visual_glitch",
                    "SUPER_HIGH",
                    str(len(broken))
                    + " screen size(s) look broken: "
                    + names_text
                    + ", with issues including "
                    + whats_text
                    + ".",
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
                        add_finding(
                            "visual_quality",
                            "MEDIUM",
                            "Average visual quality is "
                            + format(round(average, 1), ".1f")
                            + " out of 10 across "
                            + str(len(visual_ok))
                            + " screen size(s).",
                        )
                    else:
                        add_passed("visual_quality")
    except Exception:
        add_not_checked("visual", "No visual data is available.")

    # Quote path section.
    try:
        quote_path = data.get("quote_path")
        if isinstance(quote_path, dict) and quote_path.get("error") is None:
            found = quote_path.get("found")
            if isinstance(found, bool):
                if found is False:
                    signals = quote_path.get("signals")
                    signals_count = len(signals) if isinstance(signals, list) else 0
                    add_finding(
                        "quote_path",
                        "MEDIUM",
                        "The quote path check found 0 quote paths from "
                        + str(signals_count)
                        + " signal(s).",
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
        if repair_total_low_usd >= 900 or super_high_count >= 3:
            recommendation = "rebuild"
        else:
            recommendation = "repair"
    except Exception:
        recommendation = "repair"

    try:
        if recommendation == "rebuild":
            recommendation_reason = (
                "Repair cost starts at "
                + _format_money(repair_total_low_usd)
                + " to "
                + _format_money(repair_total_high_usd)
                + " with "
                + str(super_high_count)
                + " critical findings, so a rebuild is recommended."
            )
        else:
            recommendation_reason = (
                "Repair cost starts at "
                + _format_money(repair_total_low_usd)
                + " to "
                + _format_money(repair_total_high_usd)
                + " with "
                + str(super_high_count)
                + " critical findings, so repair is recommended."
            )
    except Exception:
        recommendation_reason = "Repair cost starts at $0 to $0 with 0 critical findings, so repair is recommended."

    return {
        "findings": findings,
        "passed": passed,
        "not_checked": not_checked,
        "repair_total_low_usd": int(repair_total_low_usd),
        "repair_total_high_usd": int(repair_total_high_usd),
        "rebuild_low_usd": REBUILD_LOW_USD,
        "rebuild_high_usd": REBUILD_HIGH_USD,
        "recommendation": recommendation,
        "recommendation_reason": recommendation_reason,
    }
