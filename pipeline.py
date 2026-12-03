import json
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as _FuturesTimeoutError
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from checks_http import run_http_checks
from checks_render import run_render_checks
from checks_seo import run_seo_checks
from checks_trust import run_trust_checks
from checks_browser import run_browser_checks
from content_review import review_content, review_privacy_policy
from shopper import run_shopper
from pagespeed import run_pagespeed
from vision import judge_viewports
from findings import build_findings
from findings_extra import build_extra_findings, merge_findings
from report import write_report
from fixes import write_fix_patches
from verify import verify_report
from botwall import check_bot_wall
from evidence import capture_evidence
from crawl import crawl_site


RUNS_DIR = Path(__file__).resolve().parent / "runs"


def run_audit(url, pagespeed_timeout=20):
    _start_perf = time.perf_counter()
    _audit_id = ""
    _url = ""
    _run_dir = RUNS_DIR
    _facts = {}
    _reports = {"en": {"error": "not available"}, "es": {"error": "not available"}}
    _step_seconds = {"measure": 0.0, "vision": 0.0, "report": 0.0, "verify": 0.0}
    _visual = []
    _fix_code = {}
    _evidence = {}
    _more_pages = {"links_found": 0, "pages": [], "calls": 0, "estimated_cost_usd": 0.0, "error": "not available"}
    _verify_default = {"ok": False, "faithful": False, "checked_claims": 0, "violations": [], "estimated_cost_usd": 0.0, "seconds": 0.0, "elapsed_seconds": 0.0}
    _verification = {"en": dict(_verify_default), "es": dict(_verify_default)}
    _shopper_result = {"ran": False, "error": "not available"}
    _content_result = {}
    _privacy_result = {}
    _fut_shopper = None
    _shopper_executor = None
    _shopper_still_running = False
    _fut_crawl_early = None
    _crawl_executor = None
    _crawl_still_running = False
    _crawl_result = {"links_found": 0, "pages": [], "calls": 0, "estimated_cost_usd": 0.0, "error": "not available"}
    try:
        try:
            _url = str(url).strip() if url is not None else ""
        except Exception:
            _url = ""
        if "://" not in _url:
            _url = "https://" + _url
        url = _url
        _audit_id = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
        audit_id = _audit_id
        _run_dir = RUNS_DIR / audit_id
        run_dir = _run_dir
        try:
            run_dir.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass
        _measure_start = time.perf_counter()
        _host = ""
        try:
            _host = urlparse(url).hostname or ""
            _host = str(_host).lower()
        except Exception:
            _host = ""
        _is_local = _host in ("127.0.0.1", "localhost")
        _http_result = {"error": "not available"}
        _render_result = {"error": "not available"}
        _pagespeed_result = {"error": "not available"}
        _bot_wall_result = {"error": "not available"}
        _seo_result = {"error": "not available"}
        _trust_result = {"error": "not available"}
        _browser_result = {"error": "not available"}
        _shopper_executor = ThreadPoolExecutor(max_workers=1)
        _crawl_executor = ThreadPoolExecutor(max_workers=1)
        _fut_crawl_early = _crawl_executor.submit(crawl_site, url, run_dir, audit_id)
        _executor = ThreadPoolExecutor(max_workers=7)
        try:
            _fut_http = _executor.submit(run_http_checks, url)
            _fut_render = _executor.submit(run_render_checks, url, run_dir)
            _fut_bot = _executor.submit(check_bot_wall, url)
            _fut_seo = _executor.submit(run_seo_checks, url)
            _fut_trust = _executor.submit(run_trust_checks, url)
            _fut_browser = _executor.submit(run_browser_checks, url)
            def _run_shopper_guarded():
                try:
                    _bot_res = _fut_bot.result(timeout=45)
                except (_FuturesTimeoutError, TimeoutError):
                    _bot_res = {"detected": False, "reason": "", "http_status": 0, "error": "timed out"}
                except Exception as _exc:
                    _bot_res = {"detected": False, "reason": "", "http_status": 0, "error": str(_exc)}
                try:
                    _bot_det = isinstance(_bot_res, dict) and _bot_res.get("detected") is True
                except Exception:
                    _bot_det = False
                if _bot_det:
                    return {"ran": False, "error": "bot wall detected"}
                return run_shopper(url, run_dir, audit_id)
            _fut_shopper = _shopper_executor.submit(_run_shopper_guarded)
            _fut_ps = None
            if not _is_local:
                _fut_ps = _executor.submit(run_pagespeed, url, pagespeed_timeout)
            try:
                _http_result = _fut_http.result(timeout=45)
            except (_FuturesTimeoutError, TimeoutError):
                _http_result = {"error": "timed out"}
            except Exception as _exc:
                _http_result = {"error": str(_exc)}
            try:
                _render_result = _fut_render.result(timeout=45)
            except (_FuturesTimeoutError, TimeoutError):
                _render_result = {"error": "timed out"}
            except Exception as _exc:
                _render_result = {"error": str(_exc)}
            try:
                _bot_wall_result = _fut_bot.result(timeout=45)
            except (_FuturesTimeoutError, TimeoutError):
                _bot_wall_result = {"detected": False, "reason": "", "http_status": 0, "error": "timed out"}
            except Exception as _exc:
                _bot_wall_result = {"detected": False, "reason": "", "http_status": 0, "error": str(_exc)}
            try:
                _seo_result = _fut_seo.result(timeout=45)
            except (_FuturesTimeoutError, TimeoutError):
                _seo_result = {"error": "timed out"}
            except Exception as _exc:
                _seo_result = {"error": str(_exc)}
            try:
                _trust_result = _fut_trust.result(timeout=45)
            except (_FuturesTimeoutError, TimeoutError):
                _trust_result = {"error": "timed out"}
            except Exception as _exc:
                _trust_result = {"error": str(_exc)}
            try:
                _browser_result = _fut_browser.result(timeout=45)
            except (_FuturesTimeoutError, TimeoutError):
                _browser_result = {"error": "timed out"}
            except Exception as _exc:
                _browser_result = {"error": str(_exc)}
            if _is_local:
                _pagespeed_result = {"score": None, "top_issues": [], "error": "not reachable from the public internet"}
            else:
                try:
                    _pagespeed_result = _fut_ps.result(timeout=45)
                except (_FuturesTimeoutError, TimeoutError):
                    _pagespeed_result = {"error": "timed out"}
                except Exception as _exc:
                    _pagespeed_result = {"error": str(_exc)}
        finally:
            try:
                _executor.shutdown(wait=False)
            except Exception:
                pass
        _step_seconds["measure"] = float(time.perf_counter() - _measure_start)
        if not isinstance(_http_result, dict):
            _http_result = {"error": "not available"}
        if not isinstance(_render_result, dict):
            _render_result = {"error": "not available"}
        if not isinstance(_pagespeed_result, dict):
            _pagespeed_result = {"error": "not available"}
        if not isinstance(_bot_wall_result, dict):
            _bot_wall_result = {"error": "not available"}
        if not isinstance(_seo_result, dict):
            _seo_result = {"error": "not available"}
        if not isinstance(_trust_result, dict):
            _trust_result = {"error": "not available"}
        if not isinstance(_browser_result, dict):
            _browser_result = {"error": "not available"}
        _ssl = _http_result.get("ssl")
        if _ssl is None:
            _ssl = {"error": "not available"}
        _links = _http_result.get("links")
        if _links is None:
            _links = {"error": "not available"}
        _quote_path = _http_result.get("quote_path")
        if _quote_path is None:
            _quote_path = {"error": "not available"}
        try:
            _checked_at = datetime.now().astimezone().isoformat()
        except Exception:
            _checked_at = ""
        _facts = {
            "url": url,
            "final_url": _http_result.get("final_url") or url,
            "checked_at": _checked_at,
            "ssl": _ssl,
            "links": _links,
            "quote_path": _quote_path,
            "pagespeed_mobile": _pagespeed_result,
            "render": _render_result,
            "bot_wall": _bot_wall_result,
            "seo": _seo_result,
            "trust": _trust_result,
            "browser": _browser_result,
        }
        facts = _facts
        _vision_start = time.perf_counter()
        _viewports = []
        try:
            _vp = _render_result.get("viewports")
            if isinstance(_vp, list):
                _viewports = _vp
        except Exception:
            _viewports = []
        _bot_detected = False
        try:
            _bot_detected = isinstance(_bot_wall_result, dict) and _bot_wall_result.get("detected") is True
        except Exception:
            _bot_detected = False
        _page_text_value = ""
        _privacy_link_value = None
        try:
            if isinstance(_browser_result, dict):
                _page_text_value = _browser_result.get("page_text")
                if _page_text_value is None:
                    _page_text_value = ""
                _privacy_link_value = _browser_result.get("privacy_link")
        except Exception:
            _page_text_value = ""
            _privacy_link_value = None
        _content_result = {"error": "not available"}
        _privacy_result = {"error": "not available"}
        _visual = []
        _executor_v = ThreadPoolExecutor(max_workers=3)
        try:
            _fut_visual = None
            if not _bot_detected:
                _fut_visual = _executor_v.submit(judge_viewports, _viewports, audit_id)
            _fut_content = _executor_v.submit(review_content, _page_text_value, url, audit_id)
            _fut_privacy = _executor_v.submit(review_privacy_policy, _privacy_link_value, audit_id)
            if _fut_visual is not None:
                try:
                    _visual = _fut_visual.result(timeout=60)
                except (_FuturesTimeoutError, TimeoutError):
                    _visual = []
                except Exception:
                    _visual = []
            try:
                _content_result = _fut_content.result(timeout=40)
            except (_FuturesTimeoutError, TimeoutError):
                _content_result = {"error": "timed out"}
            except Exception as _exc:
                _content_result = {"error": str(_exc)}
            try:
                _privacy_result = _fut_privacy.result(timeout=40)
            except (_FuturesTimeoutError, TimeoutError):
                _privacy_result = {"error": "timed out"}
            except Exception as _exc:
                _privacy_result = {"error": str(_exc)}
        finally:
            try:
                _executor_v.shutdown(wait=False)
            except Exception:
                pass
        if _bot_detected:
            _visual = []
        if _visual is None:
            _visual = []
        if not isinstance(_content_result, dict):
            _content_result = {"error": "not available"}
        if not isinstance(_privacy_result, dict):
            _privacy_result = {"error": "not available"}
        facts["content"] = _content_result
        facts["privacy"] = _privacy_result
        try:
            _browser_obj = facts.get("browser") if isinstance(facts, dict) else None
            if isinstance(_browser_obj, dict):
                _pt = _browser_obj.pop("page_text", "")
                try:
                    _pt_len = len(_pt) if _pt is not None else 0
                except Exception:
                    _pt_len = 0
                _browser_obj["page_text_chars"] = _pt_len
                facts["page_text_chars"] = _pt_len
            else:
                facts["page_text_chars"] = 0
        except Exception:
            pass
        facts["visual"] = _visual
        if _fut_shopper is not None:
            try:
                _shopper_result = _fut_shopper.result(timeout=15)
            except Exception as _exc:
                if _fut_shopper.done():
                    _shopper_result = {"ran": False, "error": str(_exc)}
                else:
                    _shopper_result = {"ran": False, "error": "did not finish in time"}
                    _shopper_still_running = True
        if not isinstance(_shopper_result, dict):
            _shopper_result = {"error": "not available"}
        facts["shopper"] = _shopper_result
        if _fut_crawl_early is not None:
            try:
                _crawl_result = _fut_crawl_early.result(timeout=15)
            except Exception as _exc:
                if _fut_crawl_early.done():
                    _crawl_result = {"links_found": 0, "pages": [], "calls": 0, "estimated_cost_usd": 0.0, "error": str(_exc)}
                else:
                    _crawl_result = {"links_found": 0, "pages": [], "calls": 0, "estimated_cost_usd": 0.0, "error": "did not finish in time"}
                    _crawl_still_running = True
        if not isinstance(_crawl_result, dict):
            _crawl_result = {"links_found": 0, "pages": [], "calls": 0, "estimated_cost_usd": 0.0, "error": "not available"}
        facts["more_pages"] = _crawl_result
        _more_pages = _crawl_result
        try:
            _first_findings = build_findings(facts)
            _second_findings = build_extra_findings(facts)
            _merged_findings = merge_findings(_first_findings, _second_findings)
            if isinstance(_merged_findings, dict):
                facts.update(_merged_findings)
        except Exception:
            pass
        _step_seconds["vision"] = float(time.perf_counter() - _vision_start)
        _report_start = time.perf_counter()
        _rep_en = {"error": "not available"}
        _rep_es = {"error": "not available"}
        _fix_result = {}
        _evidence_result = {}
        _findings_list = []
        try:
            _fl = facts.get("findings")
            if isinstance(_fl, list):
                _findings_list = _fl
        except Exception:
            _findings_list = []
        _dead_links = []
        try:
            _links_obj = facts.get("links") if isinstance(facts, dict) else None
            _dead_entries = []
            if isinstance(_links_obj, dict):
                for _lk in ("dead", "dead_links", "broken", "broken_links", "dead_urls", "broken_urls"):
                    _lv = _links_obj.get(_lk)
                    if isinstance(_lv, list) and _lv:
                        _dead_entries = _lv
                        break
                if not _dead_entries:
                    _lv = _links_obj.get("links")
                    if isinstance(_lv, list):
                        for _e in _lv:
                            if isinstance(_e, dict) and (_e.get("dead") is True or _e.get("broken") is True or (isinstance(_e.get("status"), int) and not isinstance(_e.get("status"), bool) and _e.get("status") >= 400) or (isinstance(_e.get("status_code"), int) and not isinstance(_e.get("status_code"), bool) and _e.get("status_code") >= 400)):
                                _dead_entries.append(_e)
            elif isinstance(_links_obj, list):
                _dead_entries = _links_obj
            for _entry in _dead_entries:
                if isinstance(_entry, dict):
                    _u = _entry.get("url")
                    if _u:
                        _dead_links.append(_u)
                elif isinstance(_entry, str) and _entry:
                    _dead_links.append(_entry)
        except Exception:
            _dead_links = []
        _visual_issues = []
        try:
            if isinstance(_visual, list):
                for _item in _visual:
                    if isinstance(_item, dict) and _item.get("name") == "phone_390x844":
                        _iss = _item.get("issues")
                        if isinstance(_iss, list):
                            _visual_issues = _iss
                        break
        except Exception:
            _visual_issues = []
        _visual_screenshot = None
        _quote_targets = []
        def _qt_quote(_obj):
            if isinstance(_obj, str):
                return _obj
            if isinstance(_obj, dict):
                for _k in ("quote", "quoted_text", "snippet", "excerpt", "text", "sample", "example", "evidence", "context", "content", "description", "detail", "message"):
                    _v = _obj.get(_k)
                    if isinstance(_v, str) and _v:
                        return _v
            return None
        def _qt_kind(_obj):
            if isinstance(_obj, dict):
                for _k in ("kind", "type", "category", "issue_kind", "issue_type"):
                    _v = _obj.get(_k)
                    if isinstance(_v, str) and _v.strip():
                        return _v.strip().lower()
            return ""
        def _qt_issue_list(_obj):
            if isinstance(_obj, list):
                return _obj
            if isinstance(_obj, dict):
                for _k in ("issues", "problems", "content_issues", "findings", "items", "content_problems", "results", "errors"):
                    _v = _obj.get(_k)
                    if isinstance(_v, list) and _v:
                        return _v
                _c = _obj.get("content")
                if isinstance(_c, (dict, list)):
                    return _qt_issue_list(_c)
            return []
        def _qt_clean_url(_val):
            if isinstance(_val, str) and _val:
                return _val.split("#", 1)[0]
            return None
        try:
            _screenshot_sources = []
            if isinstance(_visual, list):
                _screenshot_sources.append(_visual)
            if isinstance(_viewports, list):
                _screenshot_sources.append(_viewports)
            try:
                _rv = _render_result.get("viewports") if isinstance(_render_result, dict) else None
                if isinstance(_rv, list):
                    _screenshot_sources.append(_rv)
            except Exception:
                pass
            for _src in _screenshot_sources:
                if _visual_screenshot:
                    break
                for _vp_item in _src:
                    if isinstance(_vp_item, dict):
                        _nm = _vp_item.get("name") or _vp_item.get("viewport") or _vp_item.get("viewport_name")
                        if _nm == "phone_390x844":
                            for _k in ("screenshot_path", "screenshot", "path", "image_path", "screenshot_file", "file_path", "image", "file", "png_path", "screenshot_png"):
                                _v = _vp_item.get(_k)
                                if isinstance(_v, str) and _v:
                                    _visual_screenshot = _v
                                    break
                                if isinstance(_v, dict):
                                    for _nk in ("path", "screenshot_path", "file_path", "file", "image_path", "image"):
                                        _nv = _v.get(_nk)
                                        if isinstance(_nv, str) and _nv:
                                            _visual_screenshot = _nv
                                            break
                                    if _visual_screenshot:
                                        break
                            if _visual_screenshot:
                                break
        except Exception:
            _visual_screenshot = None
        try:
            _content_issues = _qt_issue_list(facts.get("content") if isinstance(facts, dict) else None)
            if not _content_issues:
                _content_issues = _qt_issue_list(_content_result)
            _content_map = [
                ("content_typos", {"typo"}),
                ("content_placeholders", {"placeholder", "template_leftover"}),
                ("content_untranslated", {"untranslated"}),
                ("content_outdated", {"outdated"}),
            ]
            for _check_name, _kinds in _content_map:
                for _iss in _content_issues:
                    if _qt_kind(_iss) in _kinds:
                        _q = _qt_quote(_iss)
                        if isinstance(_q, str) and len(_q) >= 4:
                            _quote_targets.append({"check": _check_name, "url": url, "quote": _q})
                            break
        except Exception:
            pass
        try:
            _privacy_url = None
            _privacy_sources = []
            if isinstance(_privacy_result, dict):
                _privacy_sources.append(_privacy_result)
            _pf = facts.get("privacy") if isinstance(facts, dict) else None
            if isinstance(_pf, dict):
                _privacy_sources.append(_pf)
            _bf = facts.get("browser") if isinstance(facts, dict) else None
            if isinstance(_bf, dict):
                _privacy_sources.append(_bf)
            if isinstance(_browser_result, dict):
                _privacy_sources.append(_browser_result)
            for _src in _privacy_sources:
                for _k in ("privacy_link", "privacy_url", "policy_link", "policy_url", "link", "url", "address", "href"):
                    _privacy_url = _qt_clean_url(_src.get(_k))
                    if _privacy_url:
                        break
                if _privacy_url:
                    break
            if not _privacy_url:
                _privacy_url = _qt_clean_url(_privacy_link_value)
            if _privacy_url:
                _privacy_problems = _qt_issue_list(_privacy_result)
                if not _privacy_problems:
                    _privacy_problems = _qt_issue_list(_pf)
                for _prob in _privacy_problems:
                    _q = _qt_quote(_prob)
                    if isinstance(_q, str) and len(_q) >= 4:
                        _quote_targets.append({"check": "privacy_policy_unfinished", "url": _privacy_url, "quote": _q})
                        break
        except Exception:
            pass
        try:
            _more_obj = facts.get("more_pages") if isinstance(facts, dict) else None
            _pages_list = []
            if isinstance(_more_obj, dict):
                for _k in ("pages", "inner_pages", "crawled_pages", "results", "items"):
                    _v = _more_obj.get(_k)
                    if isinstance(_v, list) and _v:
                        _pages_list = _v
                        break
            elif isinstance(_more_obj, list):
                _pages_list = _more_obj
            _inner_done = False
            for _page in _pages_list:
                if _inner_done:
                    break
                if not isinstance(_page, dict):
                    continue
                _page_url = None
                for _k in ("url", "final_url", "address", "link", "href", "page_url"):
                    _cand = _page.get(_k)
                    if isinstance(_cand, str) and _cand:
                        _page_url = _cand
                        break
                if not _page_url:
                    continue
                _inner_issues = _qt_issue_list(_page)
                if not _inner_issues:
                    _inner_issues = _qt_issue_list(_page.get("content"))
                for _iss in _inner_issues:
                    if _qt_kind(_iss) in ("placeholder", "template_leftover", "typo"):
                        _q = _qt_quote(_iss)
                        if isinstance(_q, str) and len(_q) >= 4:
                            _quote_targets.append({"check": "inner_pages_content", "url": _page_url, "quote": _q})
                            _inner_done = True
                            break
        except Exception:
            pass
        _executor2 = ThreadPoolExecutor(max_workers=5)
        try:
            _fut_en = _executor2.submit(write_report, facts, "en", audit_id)
            _fut_es = _executor2.submit(write_report, facts, "es", audit_id)
            _fut_fix = _executor2.submit(write_fix_patches, _findings_list, url, audit_id)
            _fut_evidence = _executor2.submit(capture_evidence, url, run_dir, _findings_list, _dead_links, visual_issues=_visual_issues, visual_screenshot=_visual_screenshot, quote_targets=_quote_targets)
            try:
                _rep_en = _fut_en.result(timeout=75)
            except (_FuturesTimeoutError, TimeoutError):
                _rep_en = {"error": "timed out"}
            except Exception as _exc:
                _rep_en = {"error": str(_exc)}
            try:
                _rep_es = _fut_es.result(timeout=75)
            except (_FuturesTimeoutError, TimeoutError):
                _rep_es = {"error": "timed out"}
            except Exception as _exc:
                _rep_es = {"error": str(_exc)}
            try:
                _fix_result = _fut_fix.result(timeout=60)
            except (_FuturesTimeoutError, TimeoutError):
                _fix_result = {}
            except Exception:
                _fix_result = {}
            try:
                _evidence_result = _fut_evidence.result(timeout=45)
            except (_FuturesTimeoutError, TimeoutError):
                _evidence_result = {}
            except Exception:
                _evidence_result = {}
        finally:
            try:
                _executor2.shutdown(wait=False)
            except Exception:
                pass
        if not isinstance(_crawl_result, dict):
            _crawl_result = {"links_found": 0, "pages": [], "calls": 0, "estimated_cost_usd": 0.0, "error": "not available"}
        _more_pages = _crawl_result
        if not isinstance(_fix_result, dict):
            _fix_result = {}
        if not isinstance(_evidence_result, dict):
            _evidence_result = {}
        _fix_code = _fix_result
        _evidence = _evidence_result
        _reports = {"en": _rep_en, "es": _rep_es}
        reports = _reports
        _step_seconds["report"] = float(time.perf_counter() - _report_start)
        _verify_start = time.perf_counter()
        _ver_en = dict(_verify_default)
        _ver_es = dict(_verify_default)
        _executor3 = ThreadPoolExecutor(max_workers=2)
        try:
            _fut_ver_en = _executor3.submit(verify_report, facts, _rep_en, audit_id)
            _fut_ver_es = _executor3.submit(verify_report, facts, _rep_es, audit_id)
            try:
                _ver_en = _fut_ver_en.result(timeout=40)
            except (_FuturesTimeoutError, TimeoutError):
                _ver_en = dict(_verify_default)
            except Exception:
                _ver_en = dict(_verify_default)
            try:
                _ver_es = _fut_ver_es.result(timeout=40)
            except (_FuturesTimeoutError, TimeoutError):
                _ver_es = dict(_verify_default)
            except Exception:
                _ver_es = dict(_verify_default)
        finally:
            try:
                _executor3.shutdown(wait=False)
            except Exception:
                pass
        if not isinstance(_ver_en, dict):
            _ver_en = dict(_verify_default)
        if not isinstance(_ver_es, dict):
            _ver_es = dict(_verify_default)
        _verification = {"en": _ver_en, "es": _ver_es}
        _step_seconds["verify"] = float(time.perf_counter() - _verify_start)
        if _shopper_still_running and _fut_shopper is not None:
            try:
                _late_shopper_result = _fut_shopper.result(timeout=10)
                _shopper_still_running = False
                if not isinstance(_late_shopper_result, dict):
                    _shopper_result = {"error": "not available"}
                else:
                    _shopper_result = dict(_late_shopper_result)
                    _shopper_result["late"] = True
            except Exception as _exc:
                if _fut_shopper.done():
                    _shopper_result = {"ran": False, "error": str(_exc)}
                    _shopper_still_running = False
        if _crawl_still_running and _fut_crawl_early is not None:
            try:
                _late_crawl_result = _fut_crawl_early.result(timeout=10)
                _crawl_still_running = False
                if not isinstance(_late_crawl_result, dict):
                    _crawl_result = {"links_found": 0, "pages": [], "calls": 0, "estimated_cost_usd": 0.0, "error": "not available"}
                    _more_pages = _crawl_result
                else:
                    _crawl_result = dict(_late_crawl_result)
                    _crawl_result["late"] = True
                    _more_pages = _crawl_result
            except Exception as _exc:
                if _fut_crawl_early.done():
                    _crawl_result = {"links_found": 0, "pages": [], "calls": 0, "estimated_cost_usd": 0.0, "error": str(_exc)}
                    _more_pages = _crawl_result
                    _crawl_still_running = False
        _ember_calls = 4
        _cost_total = 0.0
        _crawl_calls = 0
        try:
            _ok_count = 0
            if isinstance(_visual, list):
                for _item in _visual:
                    if isinstance(_item, dict) and isinstance(_item.get("ok"), bool):
                        _ok_count += 1
                    if isinstance(_item, dict):
                        _v = _item.get("estimated_cost_usd")
                        if _v is not None and not isinstance(_v, bool):
                            try:
                                _cost_total += float(_v)
                            except Exception:
                                pass
            _fix_count = int(len(_fix_code)) if isinstance(_fix_code, dict) else 0
            _crawl_calls = 0
            if isinstance(_more_pages, dict):
                _cc = _more_pages.get("calls")
                if _cc is not None and not isinstance(_cc, bool):
                    try:
                        _crawl_calls = int(_cc)
                    except Exception:
                        _crawl_calls = 0
            _privacy_calls = 1 if isinstance(_privacy_result, dict) and _privacy_result.get("found") is True else 0
            _shopper_calls = 0
            if isinstance(_shopper_result, dict):
                _sc = _shopper_result.get("calls")
                if _sc is not None and not isinstance(_sc, bool):
                    try:
                        _shopper_calls = int(_sc)
                    except Exception:
                        _shopper_calls = 0
            _ember_calls = int(_ok_count + 2 + _fix_count + 2 + _crawl_calls + 1 + _privacy_calls + _shopper_calls)
        except Exception:
            _ember_calls = 4
            _fix_count = int(len(_fix_code)) if isinstance(_fix_code, dict) else 0
        try:
            for _rep in (_rep_en, _rep_es):
                if isinstance(_rep, dict):
                    _v = _rep.get("estimated_cost_usd")
                    if _v is not None and not isinstance(_v, bool):
                        try:
                            _cost_total += float(_v)
                        except Exception:
                            pass
        except Exception:
            pass
        try:
            if isinstance(_fix_code, dict):
                for _entry in _fix_code.values():
                    if isinstance(_entry, dict):
                        _v = _entry.get("estimated_cost_usd")
                        if _v is not None and not isinstance(_v, bool):
                            try:
                                _cost_total += float(_v)
                            except Exception:
                                pass
        except Exception:
            pass
        try:
            for _ver in (_ver_en, _ver_es):
                if isinstance(_ver, dict):
                    _v = _ver.get("estimated_cost_usd")
                    if _v is not None and not isinstance(_v, bool):
                        try:
                            _cost_total += float(_v)
                        except Exception:
                            pass
        except Exception:
            pass
        try:
            if isinstance(_more_pages, dict):
                _v = _more_pages.get("estimated_cost_usd")
                if _v is not None and not isinstance(_v, bool):
                    try:
                        _cost_total += float(_v)
                    except Exception:
                        pass
        except Exception:
            pass
        try:
            for _extra_res in (_content_result, _privacy_result, _shopper_result):
                if isinstance(_extra_res, dict):
                    _v = _extra_res.get("estimated_cost_usd")
                    if _v is not None and not isinstance(_v, bool):
                        try:
                            _cost_total += float(_v)
                        except Exception:
                            pass
        except Exception:
            pass
        _elapsed = round(float(time.perf_counter() - _start_perf), 1)
        if not isinstance(_elapsed, float):
            _elapsed = float(_elapsed)
        result = {
            "audit_id": audit_id,
            "url": url,
            "run_dir": str(run_dir),
            "elapsed_seconds": _elapsed,
            "step_seconds": {
                "measure": float(_step_seconds["measure"]),
                "vision": float(_step_seconds["vision"]),
                "report": float(_step_seconds["report"]),
                "verify": float(_step_seconds.get("verify", 0.0)),
            },
            "ember_calls": int(_ember_calls),
            "ember_cost_usd": round(float(_cost_total), 6),
            "model": "muse-ember-1.0",
            "facts": facts,
            "reports": reports,
            "fix_code": _fix_code,
            "evidence": _evidence,
            "more_pages": _more_pages,
            "verification": _verification,
            "shopper": _shopper_result,
        }
        try:
            run_dir.mkdir(parents=True, exist_ok=True)
            with open(run_dir / "measured_facts.json", "w", encoding="utf-8") as _f:
                json.dump(facts, _f, ensure_ascii=False, indent=2, default=str)
        except Exception:
            pass
        try:
            run_dir.mkdir(parents=True, exist_ok=True)
            with open(run_dir / "result.json", "w", encoding="utf-8") as _f:
                json.dump(result, _f, ensure_ascii=False, indent=2, default=str)
        except Exception:
            pass
        return result
    except Exception as _exc:
        try:
            _elapsed = round(float(time.perf_counter() - _start_perf), 1)
        except Exception:
            _elapsed = 0.0
        try:
            if not isinstance(_facts, dict):
                _facts = {}
            if not isinstance(_reports, dict) or "en" not in _reports or "es" not in _reports:
                _reports = {"en": {"error": str(_exc)}, "es": {"error": str(_exc)}}
            if not isinstance(_fix_code, dict):
                _fix_code = {}
            if not isinstance(_evidence, dict):
                _evidence = {}
            if not isinstance(_more_pages, dict):
                _more_pages = {"links_found": 0, "pages": [], "calls": 0, "estimated_cost_usd": 0.0, "error": "not available"}
            if not isinstance(_verification, dict) or "en" not in _verification or "es" not in _verification:
                _verification = {"en": dict(_verify_default), "es": dict(_verify_default)}
            _ok_count = 0
            _cost_total = 0.0
            if isinstance(_visual, list):
                for _item in _visual:
                    if isinstance(_item, dict) and isinstance(_item.get("ok"), bool):
                        _ok_count += 1
                    if isinstance(_item, dict):
                        _v = _item.get("estimated_cost_usd")
                        if _v is not None and not isinstance(_v, bool):
                            try:
                                _cost_total += float(_v)
                            except Exception:
                                pass
            for _rep in (_reports.get("en"), _reports.get("es")):
                if isinstance(_rep, dict):
                    _v = _rep.get("estimated_cost_usd")
                    if _v is not None and not isinstance(_v, bool):
                        try:
                            _cost_total += float(_v)
                        except Exception:
                            pass
            try:
                for _entry in _fix_code.values():
                    if isinstance(_entry, dict):
                        _v = _entry.get("estimated_cost_usd")
                        if _v is not None and not isinstance(_v, bool):
                            try:
                                _cost_total += float(_v)
                            except Exception:
                                pass
            except Exception:
                pass
            try:
                for _ver in (_verification.get("en"), _verification.get("es")):
                    if isinstance(_ver, dict):
                        _v = _ver.get("estimated_cost_usd")
                        if _v is not None and not isinstance(_v, bool):
                            try:
                                _cost_total += float(_v)
                            except Exception:
                                pass
            except Exception:
                pass
            _crawl_calls = 0
            try:
                if isinstance(_more_pages, dict):
                    _cc = _more_pages.get("calls")
                    if _cc is not None and not isinstance(_cc, bool):
                        try:
                            _crawl_calls = int(_cc)
                        except Exception:
                            _crawl_calls = 0
                    _v = _more_pages.get("estimated_cost_usd")
                    if _v is not None and not isinstance(_v, bool):
                        try:
                            _cost_total += float(_v)
                        except Exception:
                            pass
            except Exception:
                pass
            try:
                for _extra_res in (_content_result, _privacy_result, _shopper_result):
                    if isinstance(_extra_res, dict):
                        _v = _extra_res.get("estimated_cost_usd")
                        if _v is not None and not isinstance(_v, bool):
                            try:
                                _cost_total += float(_v)
                            except Exception:
                                pass
            except Exception:
                pass
            _privacy_calls = 0
            _shopper_calls = 0
            try:
                if isinstance(_privacy_result, dict) and _privacy_result.get("found") is True:
                    _privacy_calls = 1
                if isinstance(_shopper_result, dict):
                    _sc = _shopper_result.get("calls")
                    if _sc is not None and not isinstance(_sc, bool):
                        _shopper_calls = int(_sc)
            except Exception:
                pass
            _result = {
                "audit_id": _audit_id,
                "url": _url,
                "run_dir": str(_run_dir),
                "elapsed_seconds": float(_elapsed),
                "step_seconds": {
                    "measure": float(_step_seconds.get("measure", 0.0)),
                    "vision": float(_step_seconds.get("vision", 0.0)),
                    "report": float(_step_seconds.get("report", 0.0)),
                    "verify": float(_step_seconds.get("verify", 0.0)),
                },
                "ember_calls": int(_ok_count + 2 + len(_fix_code) + 2 + _crawl_calls + 1 + _privacy_calls + _shopper_calls),
                "ember_cost_usd": round(float(_cost_total), 6),
                "model": "muse-ember-1.0",
                "facts": _facts,
                "reports": _reports,
                "fix_code": _fix_code,
                "evidence": _evidence,
                "more_pages": _more_pages,
                "verification": _verification,
                "shopper": _shopper_result if isinstance(_shopper_result, dict) else {"ran": False, "error": "not available"},
            }
            try:
                _run_dir.mkdir(parents=True, exist_ok=True)
                with open(_run_dir / "measured_facts.json", "w", encoding="utf-8") as _f:
                    json.dump(_facts, _f, ensure_ascii=False, indent=2, default=str)
                with open(_run_dir / "result.json", "w", encoding="utf-8") as _f:
                    json.dump(_result, _f, ensure_ascii=False, indent=2, default=str)
            except Exception:
                pass
            return _result
        except Exception:
            return {
                "audit_id": "",
                "url": "",
                "run_dir": str(RUNS_DIR),
                "elapsed_seconds": 0.0,
                "step_seconds": {"measure": 0.0, "vision": 0.0, "report": 0.0, "verify": 0.0},
                "ember_calls": 4,
                "ember_cost_usd": 0.0,
                "model": "muse-ember-1.0",
                "facts": {},
                "reports": {"en": {"error": "not available"}, "es": {"error": "not available"}},
                "fix_code": {},
                "evidence": _evidence if isinstance(_evidence, dict) else {},
                "more_pages": {"links_found": 0, "pages": [], "calls": 0, "estimated_cost_usd": 0.0, "error": "not available"},
                "verification": {"en": {"ok": False, "faithful": False, "checked_claims": 0, "violations": [], "estimated_cost_usd": 0.0, "seconds": 0.0, "elapsed_seconds": 0.0}, "es": {"ok": False, "faithful": False, "checked_claims": 0, "violations": [], "estimated_cost_usd": 0.0, "seconds": 0.0, "elapsed_seconds": 0.0}},
                "shopper": {"ran": False, "error": "not available"},
            }
    finally:
        try:
            if _shopper_executor is not None:
                _shopper_executor.shutdown(wait=False)
        except Exception:
            pass
        try:
            if _crawl_executor is not None:
                _crawl_executor.shutdown(wait=False)
        except Exception:
            pass


if __name__ == "__main__":
    try:
        if len(sys.argv) < 2:
            print("Usage: python pipeline.py <url>")
        else:
            _result = run_audit(sys.argv[1])
            _facts = _result.get("facts") if isinstance(_result, dict) else {}
            _findings = _facts.get("findings") if isinstance(_facts, dict) else None
            if isinstance(_findings, (list, dict)):
                _findings_count = len(_findings)
            elif isinstance(_findings, int) and not isinstance(_findings, bool):
                _findings_count = int(_findings)
            else:
                _findings_count = 0
            _reports = _result.get("reports") if isinstance(_result, dict) else {}
            _en = _reports.get("en") if isinstance(_reports, dict) else None
            _verdict = ""
            if isinstance(_en, dict):
                _found = False
                for _key in ("verdict", "summary", "conclusion", "headline", "text", "report"):
                    if _key in _en and _en[_key]:
                        _verdict = str(_en[_key])
                        _found = True
                        break
                if not _found:
                    _verdict = str(_en)
            elif _en is not None:
                _verdict = str(_en)
            print(f"audit_id: {_result.get('audit_id', '') if isinstance(_result, dict) else ''}")
            print(f"elapsed_seconds: {_result.get('elapsed_seconds', 0) if isinstance(_result, dict) else 0}")
            print(f"ember_calls: {_result.get('ember_calls', 0) if isinstance(_result, dict) else 0}")
            print(f"ember_cost_usd: {_result.get('ember_cost_usd', 0) if isinstance(_result, dict) else 0}")
            print(f"findings: {_findings_count}")
            print(f"verdict: {_verdict}")
    except Exception as _exc:
        print(f"error: {_exc}")
