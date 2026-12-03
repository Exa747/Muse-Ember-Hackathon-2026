import json
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from checks_http import run_http_checks
from checks_render import run_render_checks
from pagespeed import run_pagespeed
from vision import judge_viewports
from findings import build_findings
from report import write_report
from fixes import write_fix_patches
from verify import verify_report
from botwall import check_bot_wall
from evidence import capture_evidence
from crawl import crawl_site


RUNS_DIR = Path(__file__).resolve().parent / "runs"


def run_audit(url, pagespeed_timeout=40):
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
        with ThreadPoolExecutor(max_workers=4) as _executor:
            _fut_http = _executor.submit(run_http_checks, url)
            _fut_render = _executor.submit(run_render_checks, url, run_dir)
            _fut_bot = _executor.submit(check_bot_wall, url)
            _fut_ps = None
            if not _is_local:
                _fut_ps = _executor.submit(run_pagespeed, url, pagespeed_timeout)
            try:
                _http_result = _fut_http.result()
            except Exception as _exc:
                _http_result = {"error": str(_exc)}
            try:
                _render_result = _fut_render.result()
            except Exception as _exc:
                _render_result = {"error": str(_exc)}
            try:
                _bot_wall_result = _fut_bot.result()
            except Exception as _exc:
                _bot_wall_result = {"detected": False, "reason": "", "http_status": 0, "error": str(_exc)}
            if _is_local:
                _pagespeed_result = {"score": None, "top_issues": [], "error": "not reachable from the public internet"}
            else:
                try:
                    _pagespeed_result = _fut_ps.result()
                except Exception as _exc:
                    _pagespeed_result = {"error": str(_exc)}
        _step_seconds["measure"] = float(time.perf_counter() - _measure_start)
        if not isinstance(_http_result, dict):
            _http_result = {"error": "not available"}
        if not isinstance(_render_result, dict):
            _render_result = {"error": "not available"}
        if not isinstance(_pagespeed_result, dict):
            _pagespeed_result = {"error": "not available"}
        if not isinstance(_bot_wall_result, dict):
            _bot_wall_result = {"error": "not available"}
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
        if _bot_detected:
            _visual = []
        else:
            try:
                _visual = judge_viewports(_viewports, audit_id)
            except Exception:
                _visual = []
        if _visual is None:
            _visual = []
        facts["visual"] = _visual
        try:
            _extra = build_findings(facts)
            if isinstance(_extra, dict):
                facts.update(_extra)
        except Exception:
            pass
        _step_seconds["vision"] = float(time.perf_counter() - _vision_start)
        _report_start = time.perf_counter()
        _rep_en = {"error": "not available"}
        _rep_es = {"error": "not available"}
        _fix_result = {}
        _evidence_result = {}
        _crawl_result = {"links_found": 0, "pages": [], "calls": 0, "estimated_cost_usd": 0.0, "error": "not available"}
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
        with ThreadPoolExecutor(max_workers=5) as _executor2:
            _fut_en = _executor2.submit(write_report, facts, "en", audit_id)
            _fut_es = _executor2.submit(write_report, facts, "es", audit_id)
            _fut_fix = _executor2.submit(write_fix_patches, _findings_list, url, audit_id)
            _fut_evidence = _executor2.submit(capture_evidence, url, run_dir, _findings_list, _dead_links)
            _fut_crawl = None
            if _bot_detected:
                _crawl_result = {"links_found": 0, "pages": [], "calls": 0, "estimated_cost_usd": 0.0, "error": "bot wall detected"}
            else:
                _fut_crawl = _executor2.submit(crawl_site, url, run_dir, audit_id)
            try:
                _rep_en = _fut_en.result()
            except Exception as _exc:
                _rep_en = {"error": str(_exc)}
            try:
                _rep_es = _fut_es.result()
            except Exception as _exc:
                _rep_es = {"error": str(_exc)}
            try:
                _fix_result = _fut_fix.result()
            except Exception:
                _fix_result = {}
            try:
                _evidence_result = _fut_evidence.result()
            except Exception:
                _evidence_result = {}
            if _fut_crawl is not None:
                try:
                    _crawl_result = _fut_crawl.result()
                except Exception as _exc:
                    _crawl_result = {"links_found": 0, "pages": [], "calls": 0, "estimated_cost_usd": 0.0, "error": str(_exc)}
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
        with ThreadPoolExecutor(max_workers=2) as _executor3:
            _fut_ver_en = _executor3.submit(verify_report, facts, _rep_en, audit_id)
            _fut_ver_es = _executor3.submit(verify_report, facts, _rep_es, audit_id)
            try:
                _ver_en = _fut_ver_en.result()
            except Exception:
                _ver_en = dict(_verify_default)
            try:
                _ver_es = _fut_ver_es.result()
            except Exception:
                _ver_es = dict(_verify_default)
        if not isinstance(_ver_en, dict):
            _ver_en = dict(_verify_default)
        if not isinstance(_ver_es, dict):
            _ver_es = dict(_verify_default)
        _verification = {"en": _ver_en, "es": _ver_es}
        _step_seconds["verify"] = float(time.perf_counter() - _verify_start)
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
            _ember_calls = int(_ok_count + 2 + _fix_count + 2 + _crawl_calls)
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
                "ember_calls": int(_ok_count + 2 + len(_fix_code) + 2 + _crawl_calls),
                "ember_cost_usd": round(float(_cost_total), 6),
                "model": "muse-ember-1.0",
                "facts": _facts,
                "reports": _reports,
                "fix_code": _fix_code,
                "evidence": _evidence,
                "more_pages": _more_pages,
                "verification": _verification,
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
            }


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
