import json
import os
import re
from pathlib import Path

import flask
from flask import Flask, make_response, render_template_string, request, send_from_directory

from pipeline import RUNS_DIR, run_audit
from url_guard import check_url

app = Flask(__name__)


@app.before_request
def _check_host_and_origin():
    try:
        host = request.host
    except Exception:
        host = ""
    if host not in ("127.0.0.1:5055", "localhost:5055"):
        return flask.abort(403)
    try:
        method = request.method
        has_origin = "Origin" in request.headers
        origin = request.headers.get("Origin", "")
    except Exception:
        return None
    if method == "POST" and has_origin:
        if origin not in ("http://127.0.0.1:5055", "http://localhost:5055"):
            return flask.abort(403)
    return None


CSS = """
* { box-sizing: border-box; }
html { scroll-behavior: smooth; overflow-x: hidden; }
body { font-family: Georgia, "Times New Roman", Times, serif; background: #f7f2e7; color: #171713; margin: 0; padding: 0; line-height: 1.6; font-size: 17px; overflow-x: hidden; }
.container { max-width: 1180px; margin: 0 auto; padding: 0 32px 72px; }
a { color: #171713; }
a:hover { color: #b91c1c; }
.mono, input, code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Courier New", monospace; }
img { max-width: 100%; }
pre { max-width: 100%; }
.site-header { border-top: 1px solid #171713; margin-top: 18px; padding-top: 12px; display: flex; align-items: baseline; justify-content: space-between; gap: 20px; }
.nameplate { font-family: Georgia, "Times New Roman", Times, serif; font-size: 34px; font-weight: 700; letter-spacing: -0.5px; line-height: 1; }
.inspector { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 1.5px; text-transform: uppercase; white-space: nowrap; }
.double-rule { border-top: 1px solid #171713; border-bottom: 1px solid #171713; height: 4px; margin-top: 12px; }
.hero-grid { display: grid; grid-template-columns: repeat(12, 1fr); gap: 32px; margin-top: 56px; }
.hero-main { grid-column: span 7; }
.hero-side { grid-column: span 5; padding-top: 10px; }
.hero-title { font-family: Georgia, "Times New Roman", Times, serif; font-size: 56px; font-weight: 700; line-height: 1.05; letter-spacing: -1px; margin: 0 0 20px; }
.hero-sub { font-size: 19px; line-height: 1.55; margin: 0 0 36px; max-width: 560px; }
.error { color: #b91c1c; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 14px; border-top: 1px solid #b91c1c; border-bottom: 1px solid #b91c1c; padding: 10px 0; margin: 0 0 28px; }
.audit-form { max-width: 620px; }
.input-row { display: flex; gap: 20px; align-items: flex-end; }
.input-row input[type="text"] { flex: 1; min-width: 0; height: 44px; padding: 0 4px; border: 0; border-bottom: 1px solid #171713; border-radius: 0; background: transparent; color: #171713; font-size: 16px; }
.input-row input[type="text"]::placeholder { color: #6b675c; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.input-row input[type="text"]:focus { outline: none; border-bottom: 2px solid #b91c1c; }
.btn-primary { height: 44px; padding: 0 26px; border: 1px solid #171713; border-radius: 0; background: #171713; color: #f7f2e7; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; font-weight: 700; letter-spacing: 1px; text-transform: uppercase; cursor: pointer; flex: none; }
.btn-primary:hover { background: #b91c1c; border-color: #b91c1c; color: #f7f2e7; }
.btn-primary:disabled { background: #8a8578; border-color: #8a8578; cursor: not-allowed; }
.demo-wrap { margin-top: 22px; }
.btn-secondary { display: inline-block; background: transparent; border: 0; border-radius: 0; padding: 0; color: #171713; font-family: Georgia, "Times New Roman", Times, serif; font-size: 16px; text-decoration: underline; text-underline-offset: 3px; cursor: pointer; }
.btn-secondary:hover { color: #b91c1c; }
.demo-note { color: #57534a; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; margin: 14px 0 0; }
.method-list { list-style: none; margin: 0; padding: 0; border-top: 1px solid #171713; }
.method-list li { display: flex; align-items: baseline; gap: 12px; padding: 13px 0; border-bottom: 1px solid #d8d0bf; }
.method-num { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
.method-title { font-size: 17px; }
.method-list li::after { content: ""; flex: 1; border-bottom: 1px dotted #8a8578; margin: 0 4px; }
.progress-panel { max-width: 620px; margin: 28px 0 0; padding-top: 8px; }
.seconds-big { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 88px; line-height: 1; font-weight: 700; }
.seconds-label { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; letter-spacing: 1.5px; text-transform: uppercase; margin: 10px 0 28px; }
.progress-step { font-family: Georgia, "Times New Roman", Times, serif; font-style: italic; font-size: 20px; color: #8a8578; padding: 8px 0; border-top: 1px solid #d8d0bf; }
.progress-step.active { color: #171713; }
.section-label { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2.5px; text-transform: uppercase; margin: 48px 0 14px; }
.section-title { font-family: Georgia, "Times New Roman", Times, serif; font-size: 30px; font-weight: 700; line-height: 1.15; margin: 0 0 18px; letter-spacing: -0.3px; }
.report-head { margin-top: 40px; }
.report-title { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 34px; line-height: 1.2; word-break: break-all; margin: 0 0 10px; font-weight: 700; }
.report-meta { display: flex; align-items: baseline; justify-content: space-between; gap: 20px; flex-wrap: wrap; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
.new-audit { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; letter-spacing: 1.5px; text-transform: uppercase; text-decoration: underline; text-underline-offset: 3px; }
.lang-switch { display: flex; gap: 28px; margin: 26px 0 0; }
.lang-switch button { background: transparent; border: 0; border-radius: 0; padding: 0 0 4px; color: #6b675c; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; letter-spacing: 2px; text-transform: uppercase; cursor: pointer; }
.lang-switch button:hover { color: #b91c1c; }
.lang-switch button.active { color: #171713; border-bottom: 2px solid #b91c1c; }
.stats-grid { display: grid; grid-template-columns: repeat(4, 1fr); border-top: 1px solid #171713; border-bottom: 1px solid #171713; margin-top: 28px; }
.stat-tile { padding: 22px 20px 18px; border-left: 1px solid #171713; }
.stat-tile:first-child { border-left: 0; padding-left: 0; }
.stat-num { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 44px; line-height: 1; word-break: break-all; }
.stat-num-model { font-size: 20px; padding-top: 8px; }
.stat-label { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 10px; letter-spacing: 2px; text-transform: uppercase; margin-top: 10px; color: #57534a; }
.step-labels { display: flex; justify-content: space-between; gap: 16px; flex-wrap: wrap; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; padding: 10px 0; border-bottom: 1px solid #d8d0bf; }
.verdict-band { border-top: 3px solid #171713; border-bottom: 3px solid #171713; padding: 34px 0 30px; margin-top: 6px; }
.verdict-text { font-family: Georgia, "Times New Roman", Times, serif; font-size: 32px; font-weight: 700; line-height: 1.2; letter-spacing: -0.5px; margin: 0; }
.verify-banner { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; margin-top: 14px; }
.verify-line { color: #171713; }
.verify-green { color: #166534; }
.verify-amber { color: #b91c1c; }
.verify-details { margin: 8px 0 0; }
.verify-details ul { margin: 8px 0 0; padding-left: 20px; }
.rec-layout { display: flex; gap: 56px; align-items: flex-start; }
.rec-badge { display: inline-block; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 28px; font-weight: 700; letter-spacing: 3px; text-transform: uppercase; padding: 10px 20px; border: 3px solid #b91c1c; color: #b91c1c; transform: rotate(-3deg); flex: none; }
.estimate-ledger { flex: 1; border-top: 1px solid #171713; }
.estimate-row { display: flex; justify-content: space-between; gap: 24px; align-items: baseline; padding: 12px 0; border-bottom: 1px solid #d8d0bf; }
.estimate-label { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2px; text-transform: uppercase; }
.estimate-value { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 22px; }
.rec-explain { font-size: 18px; max-width: 820px; margin: 22px 0 0; }
.finding-item { display: flex; flex-wrap: wrap; gap: 16px; border-top: 1px solid #171713; padding: 26px 0; container-type: inline-size; box-sizing: border-box; max-width: 100%; }
.finding-item > div:not(.finding-num):not(.evidence-box) { flex: 1 0 60%; min-width: 420px; max-width: 100%; box-sizing: border-box; }
.evidence-box { flex: 0 1 340px; width: 340px; max-width: 340px; min-width: 0; align-self: flex-start; border: 1px solid #171713; padding: 0; box-sizing: border-box; background: #f7f2e7; }
.evidence-label { display: block; width: 100%; max-width: 100%; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2px; text-transform: uppercase; margin-bottom: 8px; padding: 10px 10px 0; box-sizing: border-box; }
.evidence-img { width: auto; height: auto; max-width: 100%; max-height: 100%; display: block; object-fit: contain; object-position: top center; border: 0; cursor: zoom-in; background: #efe8d8; box-sizing: border-box; }
.img-frame { border: 1px solid #171713; background: #efe8d8; display: flex; align-items: flex-start; justify-content: center; overflow: hidden; box-sizing: border-box; margin: 0 auto; }
.img-frame img { width: auto; height: auto; max-width: 100%; max-height: 100%; object-fit: contain; object-position: top center; display: block; }
.evidence-frame { width: 340px; height: 260px; max-width: 100%; }
.proof-slip { background: #efe8d8; }
.proof-lines { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; line-height: 1.5; padding: 0 10px 10px; }
.proof-line { display: block; overflow-wrap: break-word; }
.proof-label { display: block; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2px; text-transform: uppercase; margin: 0 0 8px; }
.proof-detail { margin-top: 16px; }
.evidence-caption { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; line-height: 1.4; margin: 8px 0 0; padding: 0 10px 10px; overflow-wrap: break-word; word-break: normal; width: 100%; max-width: 100%; box-sizing: border-box; display: -webkit-box; -webkit-line-clamp: 4; -webkit-box-orient: vertical; overflow: hidden; text-overflow: ellipsis; max-height: 67px; cursor: zoom-in; }
.finding-num { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 34px; line-height: 1; flex: 0 0 48px; min-width: 0; box-sizing: border-box; }
.sev-line { display: flex; align-items: center; gap: 9px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2px; text-transform: uppercase; margin-bottom: 10px; }
.sev-square { width: 10px; height: 10px; display: inline-block; flex: none; }
.sev-critical .sev-square { background: #b91c1c; }
.sev-important .sev-square { background: #171713; }
.sev-minor .sev-square { border: 1px solid #171713; background: transparent; }
.finding-category { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2px; text-transform: uppercase; color: #57534a; }
.finding-title { font-family: Georgia, "Times New Roman", Times, serif; font-size: 25px; font-weight: 700; line-height: 1.25; margin: 0 0 10px; word-break: normal; overflow-wrap: normal; hyphens: none; width: 100%; min-width: 100%; box-sizing: border-box; }
.finding-item h3 { word-break: normal; overflow-wrap: normal; hyphens: none; }
.finding-plain { font-size: 17px; margin: 0 0 18px; max-width: 760px; }
.fix-panel { border-left: 1px solid #171713; padding-left: 18px; margin: 0 0 16px; max-width: 760px; }
.fix-panel strong { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2px; text-transform: uppercase; font-weight: 700; }
.finding-foot { text-align: right; }
.cost-chip { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
details { margin: 16px 0 0; }
.details-anim { overflow: hidden; transition: height 200ms ease, opacity 200ms ease; }
summary { cursor: pointer; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2px; text-transform: uppercase; text-decoration: underline; text-underline-offset: 4px; list-style: none; display: inline-block; }
summary:hover { color: #b91c1c; }
summary::before { content: "+"; margin-right: 8px; font-weight: 700; text-decoration: none; display: inline-block; }
details[open] > summary::before { content: "-"; margin-right: 8px; font-weight: 700; text-decoration: none; }
summary::-webkit-details-marker { display: none; }
.mono-fact { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; background: #efe8d8; border: 1px solid #d8d0bf; padding: 12px; overflow-wrap: break-word; }
.fix-code-wrap { margin: 18px 0 8px; }
.fix-code-label { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 1.5px; text-transform: uppercase; }
.review-note { color: #57534a; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 1px; margin-left: 10px; }
.fix-lang-tag { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; margin-left: 10px; color: #57534a; }
.fix-where { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; margin: 8px 0 10px; }
.fix-code-block { background: #efe8d8; color: #171713; padding: 16px; border: 1px solid #171713; border-radius: 0; overflow: hidden; white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; line-height: 1.5; margin: 0; max-width: 100%; }
.fix-code-block-wrap { max-width: 100%; }
.copy-btn { margin-top: 10px; background: transparent; border: 0; border-radius: 0; padding: 0; color: #171713; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2px; text-transform: uppercase; text-decoration: underline; text-underline-offset: 3px; cursor: pointer; }
.copy-btn:hover { color: #b91c1c; }
.first-fix { border-top: 3px solid #b91c1c; padding-top: 18px; }
.first-fix h3 { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2.5px; text-transform: uppercase; color: #b91c1c; margin: 0 0 12px; }
.first-fix p { font-size: 20px; margin: 0; max-width: 900px; }
.fine-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0 32px; }
.fine-chip { display: block; padding: 11px 0; border-top: 1px solid #d8d0bf; font-size: 16px; }
.fine-check { color: #166534; font-weight: 700; margin-right: 9px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.row-title { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2.5px; text-transform: uppercase; margin: 32px 0 14px; }
.shot-grid-phones { display: grid; grid-template-columns: repeat(3, 1fr); gap: 28px; }
.shot-grid-desktops { display: grid; grid-template-columns: repeat(3, 1fr); gap: 28px; }
.shot { border-top: 1px solid #171713; padding-top: 14px; }
.shot-img { width: auto; height: auto; max-width: 100%; max-height: 100%; display: block; object-fit: contain; object-position: top center; border: 0; border-radius: 0; cursor: zoom-in; background: #efe8d8; }
.exhibit-frame-phone { width: 220px; height: 380px; max-width: 100%; }
.exhibit-frame-desktop { width: 620px; height: 380px; max-width: 100%; }
.other-exhibit-frame { width: 100%; height: 240px; }
.shot-phone { width: 220px; max-width: 100%; }
.shot-desktop { width: 620px; max-width: 100%; }
.shot-caption { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; letter-spacing: 1px; text-transform: uppercase; margin-top: 12px; }
.shot-meta { display: flex; align-items: baseline; gap: 14px; flex-wrap: wrap; margin-top: 6px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.shot-score { font-size: 15px; font-weight: 700; }
.votes-line { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; margin: 6px 0 0; }
.broken-badge { color: #b91c1c; font-size: 11px; font-weight: 700; letter-spacing: 2px; text-transform: uppercase; }
.first-impression { font-family: Georgia, "Times New Roman", Times, serif; font-style: italic; font-size: 16px; margin: 10px 0 4px; }
.issue-list { list-style: none; margin: 10px 0 0; padding: 0; }
.issue-item { display: flex; gap: 10px; padding: 9px 0; border-top: 1px solid #d8d0bf; font-size: 15px; }
.sev-dot { width: 8px; height: 8px; flex: none; margin-top: 7px; }
.dot-critical { background: #b91c1c; }
.dot-important { background: #171713; }
.dot-minor { border: 1px solid #171713; }
.issue-sev { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 1.5px; text-transform: uppercase; }
.issue-where { display: block; color: #57534a; font-size: 13px; }
.not-checked-list { display: block; }
.muted-chip { display: block; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; padding: 10px 0; border-top: 1px solid #d8d0bf; }
.raw-panel pre { background: #efe8d8; color: #171713; padding: 18px; border: 1px solid #171713; border-radius: 0; overflow: hidden; white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; line-height: 1.5; max-width: 100%; }
.raw-panel a { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
.run-details { border-top: 1px solid #171713; margin-top: 48px; padding-top: 14px; }
.run-details > summary { font-size: 13px; }
.bot-wall { border-top: 4px solid #b91c1c; margin-top: 24px; padding-top: 14px; }
.bot-wall-label { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2.5px; text-transform: uppercase; color: #b91c1c; font-weight: 700; margin: 0 0 8px; }
.bot-wall-text { font-size: 17px; margin: 0 0 6px; }
.bot-wall-reason { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; margin: 0; overflow-wrap: break-word; }
.checklist-summary { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; margin: 0 0 12px; }
.checklist-group-head { display: flex; justify-content: space-between; align-items: baseline; gap: 16px; flex-wrap: wrap; margin: 26px 0 0; }
.checklist-group-name { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2.5px; text-transform: uppercase; }
.checklist-group-count { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
.checklist-table { border-top: 1px solid #171713; }
.checklist-row { display: grid; grid-template-columns: 180px 1fr auto; gap: 24px; align-items: baseline; padding: 12px 0; border-bottom: 1px solid #d8d0bf; }
.checklist-status { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 1.5px; text-transform: uppercase; }
.checklist-pass { color: #166534; }
.checklist-fail { color: #b91c1c; }
.checklist-not-checked { color: #57534a; }
.checklist-label { font-family: Georgia, "Times New Roman", Times, serif; font-size: 17px; }
.checklist-measured { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; text-align: right; }
.exhibits-grid { display: flex; flex-wrap: wrap; gap: 28px; }
.exhibits-grid .shot { flex: 0 1 auto; max-width: 100%; }
.other-exhibits { margin-top: 28px; }
.other-exhibits-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 28px; margin-top: 18px; }
.more-pages-meta { font-size: 13px; margin: 0 0 18px; }
.more-page-row { display: grid; grid-template-columns: 260px 1fr; gap: 24px; border-top: 1px solid #171713; padding: 24px 0; align-items: start; }
.more-page-img { width: auto; height: auto; max-width: 100%; max-height: 100%; display: block; object-fit: contain; object-position: top center; border: 0; cursor: zoom-in; background: #efe8d8; }
.more-page-frame { width: 220px; height: 380px; max-width: 100%; }
.more-page-url { font-size: 14px; overflow-wrap: break-word; margin: 0 0 8px; }
.more-page-why { margin: 0 0 8px; }
.more-page-meta { display: flex; align-items: baseline; gap: 14px; flex-wrap: wrap; margin-top: 6px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.more-page-score { font-size: 15px; font-weight: 700; }
footer { margin-top: 52px; padding: 16px 0; border-top: 1px solid #171713; border-bottom: 1px solid #171713; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
footer p { margin: 0; }
#lightbox { position: fixed; inset: 0; z-index: 100; display: none; overflow: auto; background: #f7f2e7; padding: 28px 20px 48px; }
#lightbox.open { display: block; }
.lightbox-inner { max-width: 1100px; margin: 0 auto; }
.lightbox-img { width: auto; max-width: 100%; height: auto; max-height: 80vh; display: block; margin: 0 auto; object-fit: contain; object-position: top center; border: 1px solid #171713; border-radius: 0; background: #efe8d8; }
.lightbox-hint { text-align: center; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; letter-spacing: 1.5px; text-transform: uppercase; margin: 16px 0 0; }
.scoreboard { border-top: 1px solid #171713; border-bottom: 1px solid #171713; margin-top: 28px; padding: 24px 0; display: flex; gap: 48px; align-items: flex-start; max-width: 100%; box-sizing: border-box; }
.scoreboard-left { flex: none; min-width: 0; }
.scoreboard-big { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 72px; line-height: 1; font-weight: 700; white-space: nowrap; }
.scoreboard-label { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 2px; text-transform: uppercase; margin-top: 10px; }
.scoreboard-right { flex: 1; min-width: 0; }
.scoreboard-row { display: grid; grid-template-columns: 180px 1fr auto; gap: 16px; align-items: center; padding: 8px 0; border-bottom: 1px solid #d8d0bf; }
.scoreboard-cat { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; letter-spacing: 1.5px; text-transform: uppercase; overflow-wrap: break-word; min-width: 0; }
.scoreboard-bar { display: block; height: 4px; background: #d8d0bf; min-width: 0; }
.scoreboard-fill { display: block; height: 100%; background: #171713; }
.scoreboard-count { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; white-space: nowrap; }
.scoreboard-zero .scoreboard-fill { background: transparent; }
.scoreboard-zero .scoreboard-bar { background: transparent; border: 1px solid #b91c1c; }
.scoreboard-zero .scoreboard-cat { color: #b91c1c; }
.minor-toggle { border-top: 1px solid #171713; padding-top: 14px; margin-top: 8px; }
.shopper-section { max-width: 100%; box-sizing: border-box; }
.shopper-layout { display: flex; gap: 32px; align-items: flex-start; flex-wrap: wrap; }
.shopper-badge { display: inline-block; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 28px; font-weight: 700; letter-spacing: 3px; text-transform: uppercase; padding: 10px 20px; border: 3px solid #b91c1c; color: #b91c1c; transform: rotate(-3deg); flex: none; }
.shopper-badge.reached { border-color: #166534; color: #166534; }
.shopper-badge.stuck { border-color: #b91c1c; color: #b91c1c; }
.shopper-main { flex: 1; min-width: 0; }
.shopper-sentence { font-size: 18px; margin: 0; max-width: 820px; }
.shopper-evidence { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; background: #efe8d8; border: 1px solid #d8d0bf; padding: 8px 10px; overflow-wrap: break-word; }
.shopper-note { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #57534a; margin: 10px 0 0; }
.shopper-steps { display: flex; gap: 20px; overflow-x: auto; overflow-y: hidden; max-width: 100%; padding: 14px; border: 1px solid #171713; margin-top: 18px; box-sizing: border-box; }
.shopper-step { flex: 0 0 150px; width: 150px; min-width: 0; }
.shopper-step-img { width: auto; height: auto; max-width: 100%; max-height: 100%; display: block; object-fit: contain; object-position: top center; border: 0; cursor: zoom-in; background: #efe8d8; box-sizing: border-box; }
.shopper-frame { width: 150px; height: 270px; max-width: 100%; }
.shopper-step-empty { height: 270px; }
.shopper-step-caption { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; margin: 8px 0 0; overflow-wrap: break-word; }
@media (max-width: 800px) {
.scoreboard { flex-direction: column; gap: 20px; }
.shopper-layout { flex-direction: column; gap: 20px; }
}
@media (max-width: 699px) {
.scoreboard-big { font-size: 48px; }
.scoreboard-row { grid-template-columns: 1fr; gap: 6px; }
.shopper-sentence { font-size: 16px; }
}
@media (max-width: 800px) {
.container { padding: 0 20px 56px; }
.site-header { flex-direction: column; align-items: flex-start; gap: 8px; }
.hero-grid, .stats-grid, .fine-grid, .shot-grid-phones, .shot-grid-desktops, .exhibits-grid, .other-exhibits-grid, .more-page-row { grid-template-columns: 1fr; }
.hero-main, .hero-side { grid-column: span 12; }
.hero-title { font-size: 38px; }
.verdict-text { font-size: 28px; }
.report-title { font-size: 24px; }
.input-row { flex-direction: column; align-items: stretch; }
.btn-primary { width: 100%; }
.stat-tile { border-left: 0; border-top: 1px solid #171713; padding-left: 0; }
.stat-tile:first-child { border-top: 0; }
.rec-layout { flex-direction: column; gap: 28px; }
.finding-item { grid-template-columns: 1fr; gap: 10px; }
.finding-item.has-evidence { grid-template-columns: 1fr; }
.rec-badge { transform: rotate(-2deg); }
.checklist-row { grid-template-columns: 1fr; gap: 4px; }
.checklist-measured { text-align: left; }
}
@media (max-width: 699px) {
.container { padding: 0 18px 56px; max-width: 100%; }
body { font-size: 16px; }
.hero-title { font-size: 28px; }
.verdict-text { font-size: 22px; }
.section-title { font-size: 22px; }
.finding-title { font-size: 20px; }
.report-title { font-size: 20px; word-break: break-word; overflow-wrap: anywhere; }
.nameplate { font-size: 26px; }
.rec-explain { font-size: 16px; }
.finding-plain { font-size: 16px; }
.first-fix p { font-size: 16px; }
.bot-wall-text { font-size: 16px; }
.hero-sub { font-size: 16px; }
.stats-grid { grid-template-columns: 1fr; }
.stat-tile { border-left: 0; border-top: 1px solid #171713; padding-left: 0; }
.stat-tile:first-child { border-top: 0; }
.estimate-row { flex-direction: column; align-items: flex-start; gap: 4px; }
.step-labels { flex-direction: column; gap: 4px; }
.shot-grid-phones { grid-template-columns: 1fr; }
.shot-grid-desktops { grid-template-columns: 1fr; }
.fine-grid { grid-template-columns: 1fr; }
.finding-item { grid-template-columns: auto 1fr; gap: 10px 12px; }
.finding-item.has-evidence { grid-template-columns: auto 1fr; }
.finding-item.has-evidence .evidence-box { grid-column: 1 / -1; width: 100%; max-width: 100%; }
.finding-num { font-size: 20px; }
.finding-foot { text-align: left; margin-top: 8px; }
.evidence-box { width: 100%; max-width: 100%; }
.evidence-frame, .exhibit-frame-phone, .exhibit-frame-desktop, .other-exhibit-frame, .shopper-frame, .more-page-frame { width: 100%; max-width: 100%; }
.exhibits-grid .shot, .shot-phone, .shot-desktop { width: 100%; max-width: 100%; flex: 1 1 100%; }
.shopper-step { flex: 0 0 100%; width: 100%; }
.evidence-img { width: auto; max-width: 100%; height: auto; max-height: 100%; }
.checklist-row { grid-template-columns: auto 1fr; grid-template-areas: "status label" "measured measured"; gap: 4px 12px; }
.checklist-status { grid-area: status; }
.checklist-label { grid-area: label; }
.checklist-measured { grid-area: measured; text-align: left; }
summary { min-height: 44px; display: flex; align-items: center; padding: 10px 0; box-sizing: border-box; }
.copy-btn { min-height: 44px; padding: 12px 0; }
.lang-switch button { min-height: 44px; padding: 12px 0; }
.btn-primary { min-height: 44px; }
.btn-secondary { min-height: 44px; display: inline-flex; align-items: center; }
.new-audit { min-height: 44px; display: inline-flex; align-items: center; }
button { min-height: 44px; }
.report-meta a { min-height: 44px; display: inline-flex; align-items: center; }
.raw-panel a { min-height: 44px; display: inline-flex; align-items: center; }
.fix-code-block { white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; overflow: hidden; }
.raw-panel pre { white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; overflow: hidden; }
}
@container (max-width: 819.98px) {
.finding-item > div:not(.finding-num):not(.evidence-box) { flex: 0 0 100%; width: 100%; min-width: 0; max-width: 100%; }
.finding-item .evidence-box { flex: 0 0 100%; width: 100%; max-width: 100%; }
.finding-item .evidence-img { max-width: 100%; }
.finding-item .evidence-label { max-width: 100%; }
.finding-item .evidence-caption { max-width: 100%; }
}
@media (max-width: 883px) {
.finding-item > div:not(.finding-num):not(.evidence-box) { flex: 0 0 100%; width: 100%; min-width: 0; max-width: 100%; }
.finding-item .evidence-box { flex: 0 0 100%; width: 100%; max-width: 100%; }
.finding-item .evidence-img { max-width: 100%; }
.finding-item .evidence-label { max-width: 100%; }
.finding-item .evidence-caption { max-width: 100%; }
}
"""

START_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Website QA Auditor Lite</title>
<style>""" + CSS + """</style>
</head>
<body>
<div class="container">
<header class="site-header"><div class="nameplate">QA Auditor Lite</div><div class="inspector">Inspection by Muse Ember</div></header>
<div class="double-rule"></div>
<section class="hero-grid">
<div class="hero-main">
<h1 class="hero-title">What is your website costing you?</h1>
<p class="hero-sub">Code measures. Muse Ember judges and summarizes. Ember never invents findings.</p>
{% if error %}<p class="error">{{ error }}</p>{% endif %}
<form method="post" action="/audit" id="audit-form" class="audit-form">
<div class="input-row">
<input type="text" id="url" name="url" placeholder="https://example.com" required>
<button type="submit" id="run-btn" class="btn-primary">Run inspection</button>
</div>
</form>
<div id="status" class="progress-panel" style="display:none;">
<div class="seconds-big"><span id="seconds">0</span></div>
<p class="seconds-label">seconds &rarr; report on the way</p>
<div class="progress-step" id="prog-step-1">Measuring the site in a real browser</div>
<div class="progress-step" id="prog-step-2">Ember is using the site like a customer</div>
<div class="progress-step" id="prog-step-3">Ember is looking at it on phone and computer screens</div>
<div class="progress-step" id="prog-step-4">Ember is reading every word</div>
<div class="progress-step" id="prog-step-5">Ember is writing the report and the fixes</div>
<div class="progress-step" id="prog-step-6">Ember is fact-checking itself</div>
</div>
<div class="demo-wrap">
<form method="post" action="/audit">
<input type="hidden" name="url" value="http://127.0.0.1:5055/demo-broken/">
<button type="submit" class="btn-secondary">Try the built-in broken demo site</button>
</form>
<p class="demo-note">Built-in demo: <a href="http://127.0.0.1:5055/demo-broken/">http://127.0.0.1:5055/demo-broken/</a></p>
</div>
</div>
<div class="hero-side">
<div class="section-label">Method</div>
<ol class="method-list">
<li><span class="method-num">01</span><span class="method-title">Code measures in a real browser</span></li>
<li><span class="method-num">02</span><span class="method-title">Ember uses the site like a customer</span></li>
<li><span class="method-num">03</span><span class="method-title">Ember looks and reads like a designer and an editor</span></li>
<li><span class="method-num">04</span><span class="method-title">Ember writes each fix</span></li>
<li><span class="method-num">05</span><span class="method-title">Ember checks itself</span></li>
<li><span class="method-num">06</span><span class="method-title">Owner report in English and Spanish</span></li>
</ol>
</div>
</section>
</div>
<script>
document.getElementById("audit-form").addEventListener("submit", function() {
  var form = document.getElementById("audit-form");
  var btn = document.getElementById("run-btn");
  btn.disabled = true;
  form.style.display = "none";
  var status = document.getElementById("status");
  status.style.display = "block";
  var start = Date.now();
  var el = document.getElementById("seconds");
  setInterval(function() { el.textContent = Math.floor((Date.now() - start) / 1000); }, 1000);
  var steps = document.querySelectorAll(".progress-step");
  for (var i = 0; i < steps.length; i++) {
    setTimeout(function(step) { step.className = "progress-step active"; }, i * 6000, steps[i]);
  }
});
</script>
</body>
</html>"""

REPORT_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Website QA Auditor Lite</title>
<style>""" + CSS + """</style>
</head>
<body>
<div class="container">
<header class="site-header"><div class="nameplate">QA Auditor Lite</div><div class="inspector">Inspection by Muse Ember</div></header>
<div class="double-rule"></div>
<div class="report-head">
<div class="section-label">Inspection report</div>
<h1 class="report-title">{{ url }}</h1>
<div class="report-meta"><span>Date: <span id="report-date"></span></span><a class="new-audit" href="/">New audit</a></div>
</div>
{% if checklist %}
<div class="scoreboard">
<div class="scoreboard-left">
<div class="scoreboard-big">{{ scoreboard.passed }} / {{ scoreboard.checked }}</div>
<div class="scoreboard-label">requirements met</div>
</div>
<div class="scoreboard-right">
{% for group in scoreboard.categories %}
<div class="scoreboard-row{% if group.passed == 0 %} scoreboard-zero{% endif %}">
<span class="scoreboard-cat">{{ group.category }}</span>
<span class="scoreboard-bar"><span class="scoreboard-fill" style="width: {{ group.pct }}%"></span></span>
<span class="scoreboard-count">{{ group.passed }} of {{ group.checked }}</span>
</div>
{% endfor %}
</div>
</div>
{% endif %}
{% set bot_wall_info = (facts.get("bot_wall") if (facts is defined and facts and facts.get("bot_wall")) else (bot_wall if (bot_wall is defined and bot_wall) else {"detected": False, "reason": ""})) %}
{% if bot_wall_info and bot_wall_info.get("detected") %}
<div class="bot-wall">
<p class="bot-wall-label">Bot wall detected</p>
<p class="bot-wall-text">This site answered with a bot wall or human check, so Ember did not judge the screenshots.</p>
{% if bot_wall_info.get("reason") %}<p class="bot-wall-reason">{{ bot_wall_info.get("reason") }}</p>{% endif %}
</div>
{% endif %}
<div class="lang-switch">
<button type="button" id="btn-en" class="active" onclick="showLang('en')">English</button>
<button type="button" id="btn-es" onclick="showLang('es')">ESPA&Ntilde;OL</button>
</div>
<div id="report-en">
<div class="section-label">Verdict</div>
<div class="verdict-band"><p class="verdict-text">{{ reports.en.verdict }}</p></div>
{% if shopper and shopper.get("ran") %}
<div class="shopper-section">
<div class="section-label">Mystery shopper</div>
<h2 class="section-title">Ember tried to get in touch, like a customer on a phone</h2>
<div class="shopper-layout">
{% if shopper.get("reached_goal") %}<span class="shopper-badge reached">REACHED</span>{% else %}<span class="shopper-badge stuck">STUCK</span>{% endif %}
<div class="shopper-main">
{% if shopper.get("reached_goal") %}
<p class="shopper-sentence">Ember found a way to get in touch in {{ shopper.get("steps_taken") }} steps:{% if shopper.get("evidence") %} <span class="shopper-evidence">{{ shopper.get("evidence") }}</span>{% endif %}</p>
{% if shopper.get("evidence_verified") %}<p class="shopper-note">confirmed on the page by code</p>{% endif %}
{% else %}
<p class="shopper-sentence">{{ shopper.get("stuck_reason") if shopper.get("stuck_reason") else "Ember got stuck." }}</p>
{% endif %}
</div>
</div>
{% if shopper.get("steps") %}
<div class="shopper-steps">
{% for step in shopper.get("steps") %}
<div class="shopper-step">
{% if step.get("image") %}<div class="img-frame shopper-frame"><img class="shopper-step-img" src="/shots/{{ audit_id }}/{{ step.get("image") }}" alt="Step {{ step.get("n", loop.index) }}" onclick="openLightbox(this.src)"></div>{% else %}<div class="img-frame shopper-frame shopper-step-empty"></div>{% endif %}
<p class="shopper-step-caption"><span class="shopper-step-n">{{ step.get("n", loop.index) }}</span> {{ step.get("action", "") }}</p>
</div>
{% endfor %}
</div>
{% endif %}
</div>
{% endif %}
{% if more_pages and more_pages.get("pages") %}
<div class="section-label">Beyond the first page</div>
<h2 class="section-title">Ember went beyond the first page</h2>
<p class="mono more-pages-meta">{{ more_pages.get("links_found", 0) }} links found, {{ more_pages.get("pages") | length }} pages chosen to inspect</p>
{% for page in more_pages.get("pages") %}
<div class="more-page-row">
{% if page.get("image") %}<div class="img-frame more-page-frame"><img class="more-page-img" src="/shots/{{ audit_id }}/{{ page.get("image") }}" alt="Inner page screenshot" onclick="openLightbox(this.src)"></div>{% endif %}
<div>
<div class="mono more-page-url">{{ page.get("url", "") }}</div>
<p class="more-page-why">Why Ember chose it: <em>{{ page.get("reason", "") }}</em></p>
<div class="more-page-meta"><span class="mono more-page-score">{{ page.get("quality_score", 0) }}/10</span>{% if page.get("looks_broken") %}<span class="broken-badge">LOOKS BROKEN</span>{% endif %}{% if page.get("http_status", 0) >= 400 %}<span class="broken-badge">HTTP {{ page.get("http_status", 0) }} ERROR</span>{% endif %}{% if page.get("horizontal_overflow") %}<span class="broken-badge">HORIZONTAL OVERFLOW - PAGE SCROLLS SIDEWAYS</span>{% endif %}</div>
<p class="first-impression">{{ page.get("first_impression", "") }}</p>
{% if page.get("search_description_present") is not none %}<p class="mono more-page-meta">Search description: {{ "yes" if page.get("search_description_present") else "missing" }}</p>{% endif %}
{% if page.get("main_headings_count") is not none %}<p class="mono more-page-meta">Main headings: {{ page.get("main_headings_count") }}</p>{% endif %}
{% if page.get("content_issues") %}<ul class="issue-list content-issues-list">{% for content_issue in page.get("content_issues") %}<li class="issue-item content-issue-item">{% if content_issue.get("quote", "") | trim %}<code class="mono">"{{ content_issue.get("quote", "") }}"</code> {% endif %}<span class="content-issue-problem">{{ content_issue.get("problem", "") }}</span></li>{% endfor %}</ul>{% endif %}
<details class="issues-details"><summary>{{ page.get("issues") | length }} issues Ember saw</summary>
<ul class="issue-list">{% for issue in page.get("issues") %}{% if issue.severity == "SUPER_HIGH" %}{% set issue_label = "Critical" %}{% set issue_class = "critical" %}{% elif issue.severity == "MEDIUM" %}{% set issue_label = "Important" %}{% set issue_class = "important" %}{% else %}{% set issue_label = "Minor" %}{% set issue_class = "minor" %}{% endif %}<li class="issue-item"><span class="sev-dot dot-{{ issue_class }}"></span><span><span class="issue-sev">{{ issue_label }}</span> {{ issue.what }}<span class="issue-where">{{ issue.where }}</span></span></li>{% endfor %}</ul>
</details>
</div>
</div>
{% endfor %}
{% endif %}
<div class="section-label">Recommendation</div>
<h3 class="section-title">Repair or rebuild</h3>
<div class="rec-layout">
{% set rec_en = facts.recommendation | string | upper %}
{% if rec_en == "REBUILD" %}<span class="rec-badge rec-rebuild">{{ rec_en }}</span>{% elif rec_en == "REPAIR" %}<span class="rec-badge rec-repair">{{ rec_en }}</span>{% else %}<span class="rec-badge rec-repair">{{ rec_en }}</span>{% endif %}
<div class="estimate-ledger">
<div class="estimate-row"><span class="estimate-label">Repair estimate</span><span class="estimate-value">${{ "%.2f"|format(facts.repair_total_low_usd) }} - ${{ "%.2f"|format(facts.repair_total_high_usd) }}</span></div>
<div class="estimate-row"><span class="estimate-label">Rebuild estimate</span><span class="estimate-value">${{ "%.2f"|format(facts.rebuild_low_usd) }} - ${{ "%.2f"|format(facts.rebuild_high_usd) }}</span></div>
</div>
</div>
<p class="rec-explain">{{ reports.en.repair_or_rebuild }}</p>
<div class="section-label">Findings</div>
{% set minor_en = namespace(count=0) %}
{% for finding in reports.en.findings %}{% if finding.severity != "SUPER_HIGH" and finding.severity != "MEDIUM" %}{% set minor_en.count = minor_en.count + 1 %}{% endif %}{% endfor %}
{% for finding in reports.en.findings %}
{% if finding.severity == "SUPER_HIGH" %}{% set sev_label = "Critical" %}{% set sev_class = "critical" %}{% elif finding.severity == "MEDIUM" %}{% set sev_label = "Important" %}{% set sev_class = "important" %}{% else %}{% set sev_label = "Minor" %}{% set sev_class = "minor" %}{% endif %}
{% if sev_class != "minor" %}
{% set check_name = finding.check if finding.check is defined and finding.check else "" %}
{% set fix_entry = fix_code.get(check_name) if fix_code is defined and fix_code and check_name else none %}
{% set ev_entry = evidence.get(check_name) if evidence is defined and evidence and check_name and evidence.get(check_name) else none %}
{% set proof_ns = namespace(lines=[]) %}
{% if proof_by_check is defined and proof_by_check and check_name and proof_by_check.get(check_name) %}{% set proof_ns.lines = proof_by_check.get(check_name) %}{% elif finding.proof is defined and finding.proof %}{% set proof_ns.lines = finding.proof %}{% elif facts is defined and facts and facts.get("findings") and facts.get("findings") is iterable and facts.get("findings") is not string %}{% for fact_item in facts.get("findings") %}{% if fact_item is mapping and fact_item.get("proof") and (fact_item.get("check") == check_name or fact_item.get("check_name") == check_name or fact_item.get("name") == check_name) %}{% set proof_ns.lines = fact_item.get("proof") %}{% endif %}{% endfor %}{% endif %}
{% if proof_ns.lines is string %}{% set proof_ns.lines = [proof_ns.lines] %}{% endif %}
<div class="finding-item sev-{{ sev_class }}{% if (ev_entry and ev_entry.get("image")) or proof_ns.lines %} has-evidence{% endif %}">
<div class="finding-num">{{ finding.num if finding.num is defined and finding.num else loop.index }}</div>
<div>
<div class="sev-line"><span class="sev-square"></span><span>{{ sev_label }}</span>{% if finding.category %}<span class="finding-category">{{ finding.category }}</span>{% endif %}</div>
<h3 class="finding-title">{{ finding.title }}</h3>
<p class="finding-plain">{{ finding.plain }}</p>
<div class="fix-panel"><strong>How to fix:</strong> {{ finding.fix_simple }}</div>
<div class="finding-foot"><span class="cost-chip">Rough cost ${{ "%.2f"|format(finding.cost_low_usd) }} - ${{ "%.2f"|format(finding.cost_high_usd) }}</span></div>
<details><summary>Technical detail</summary><p>{{ finding.fix_technical }}</p><p class="mono-fact">{{ finding.fact }}</p>{% if fix_entry and fix_entry.get("ok") %}<div class="fix-code-wrap"><span class="fix-code-label">Ready-to-paste fix written by Ember</span><span class="review-note">Review before use.</span><span class="fix-lang-tag">{{ fix_entry.get("language", "") }}</span><p class="fix-where">{{ fix_entry.get("where", "") }}</p><div class="fix-code-block-wrap"><pre class="fix-code-block">{{ fix_entry.get("code", "") }}</pre><button type="button" class="copy-btn" onclick="copyFixCode(this)">Copy</button></div></div>{% endif %}{% if ev_entry and ev_entry.get("image") and proof_ns.lines %}<div class="proof-detail"><span class="proof-label">Measured by code</span><div class="proof-lines">{% for proof_line in proof_ns.lines %}<span class="proof-line">{{ proof_line }}</span>{% endfor %}</div></div>{% endif %}</details>
</div>
{% if ev_entry and ev_entry.get("image") %}
<div class="evidence-box"><span class="evidence-label">Evidence</span><div class="img-frame evidence-frame"><img class="evidence-img" src="/shots/{{ audit_id }}/{{ ev_entry.get("image") }}" alt="Evidence" onclick="openLightbox(this.src)"></div>{% if ev_entry.get("caption") %}<p class="evidence-caption" onclick="openLightbox(this.previousElementSibling.firstElementChild.src)">{{ ev_entry.get("caption") }}</p>{% endif %}</div>
{% elif proof_ns.lines %}
<div class="evidence-box proof-slip"><span class="evidence-label">Measured by code</span><div class="proof-lines">{% for proof_line in proof_ns.lines %}<span class="proof-line">{{ proof_line }}</span>{% endfor %}</div></div>
{% endif %}
</div>
{% endif %}
{% endfor %}
{% if minor_en.count > 0 %}
<details class="minor-toggle"><summary>{{ minor_en.count }} minor items</summary>
{% for finding in reports.en.findings %}
{% if finding.severity == "SUPER_HIGH" %}{% set sev_label = "Critical" %}{% set sev_class = "critical" %}{% elif finding.severity == "MEDIUM" %}{% set sev_label = "Important" %}{% set sev_class = "important" %}{% else %}{% set sev_label = "Minor" %}{% set sev_class = "minor" %}{% endif %}
{% if sev_class == "minor" %}
{% set check_name = finding.check if finding.check is defined and finding.check else "" %}
{% set fix_entry = fix_code.get(check_name) if fix_code is defined and fix_code and check_name else none %}
{% set ev_entry = evidence.get(check_name) if evidence is defined and evidence and check_name and evidence.get(check_name) else none %}
{% set proof_ns = namespace(lines=[]) %}
{% if proof_by_check is defined and proof_by_check and check_name and proof_by_check.get(check_name) %}{% set proof_ns.lines = proof_by_check.get(check_name) %}{% elif finding.proof is defined and finding.proof %}{% set proof_ns.lines = finding.proof %}{% elif facts is defined and facts and facts.get("findings") and facts.get("findings") is iterable and facts.get("findings") is not string %}{% for fact_item in facts.get("findings") %}{% if fact_item is mapping and fact_item.get("proof") and (fact_item.get("check") == check_name or fact_item.get("check_name") == check_name or fact_item.get("name") == check_name) %}{% set proof_ns.lines = fact_item.get("proof") %}{% endif %}{% endfor %}{% endif %}
{% if proof_ns.lines is string %}{% set proof_ns.lines = [proof_ns.lines] %}{% endif %}
<div class="finding-item sev-{{ sev_class }}{% if (ev_entry and ev_entry.get("image")) or proof_ns.lines %} has-evidence{% endif %}">
<div class="finding-num">{{ finding.num if finding.num is defined and finding.num else loop.index }}</div>
<div>
<div class="sev-line"><span class="sev-square"></span><span>{{ sev_label }}</span>{% if finding.category %}<span class="finding-category">{{ finding.category }}</span>{% endif %}</div>
<h3 class="finding-title">{{ finding.title }}</h3>
<p class="finding-plain">{{ finding.plain }}</p>
<div class="fix-panel"><strong>How to fix:</strong> {{ finding.fix_simple }}</div>
<div class="finding-foot"><span class="cost-chip">Rough cost ${{ "%.2f"|format(finding.cost_low_usd) }} - ${{ "%.2f"|format(finding.cost_high_usd) }}</span></div>
<details><summary>Technical detail</summary><p>{{ finding.fix_technical }}</p><p class="mono-fact">{{ finding.fact }}</p>{% if fix_entry and fix_entry.get("ok") %}<div class="fix-code-wrap"><span class="fix-code-label">Ready-to-paste fix written by Ember</span><span class="review-note">Review before use.</span><span class="fix-lang-tag">{{ fix_entry.get("language", "") }}</span><p class="fix-where">{{ fix_entry.get("where", "") }}</p><div class="fix-code-block-wrap"><pre class="fix-code-block">{{ fix_entry.get("code", "") }}</pre><button type="button" class="copy-btn" onclick="copyFixCode(this)">Copy</button></div></div>{% endif %}{% if ev_entry and ev_entry.get("image") and proof_ns.lines %}<div class="proof-detail"><span class="proof-label">Measured by code</span><div class="proof-lines">{% for proof_line in proof_ns.lines %}<span class="proof-line">{{ proof_line }}</span>{% endfor %}</div></div>{% endif %}</details>
</div>
{% if ev_entry and ev_entry.get("image") %}
<div class="evidence-box"><span class="evidence-label">Evidence</span><div class="img-frame evidence-frame"><img class="evidence-img" src="/shots/{{ audit_id }}/{{ ev_entry.get("image") }}" alt="Evidence" onclick="openLightbox(this.src)"></div>{% if ev_entry.get("caption") %}<p class="evidence-caption" onclick="openLightbox(this.previousElementSibling.firstElementChild.src)">{{ ev_entry.get("caption") }}</p>{% endif %}</div>
{% elif proof_ns.lines %}
<div class="evidence-box proof-slip"><span class="evidence-label">Measured by code</span><div class="proof-lines">{% for proof_line in proof_ns.lines %}<span class="proof-line">{{ proof_line }}</span>{% endfor %}</div></div>
{% endif %}
</div>
{% endif %}
{% endfor %}
</details>
{% endif %}
{% set checklist_items = (facts.get("checklist") if (facts is defined and facts and facts.get("checklist")) else (checklist if (checklist is defined and checklist) else [])) %}
{% if checklist_items %}
{% set checklist_ns = namespace(pass_count=0, checked_count=0) %}
{% for checklist_entry in checklist_items %}{% if checklist_entry.get("status") == "pass" %}{% set checklist_ns.pass_count = checklist_ns.pass_count + 1 %}{% endif %}{% if checklist_entry.get("status") != "not_checked" %}{% set checklist_ns.checked_count = checklist_ns.checked_count + 1 %}{% endif %}{% endfor %}
<div class="section-label">Technical checklist</div>
<h2 class="section-title">What a sound website needs</h2>
<p class="checklist-summary">{{ checklist_ns.pass_count }} of {{ checklist_ns.checked_count }} requirements met</p>
{% for group in checklist_groups %}
<div class="checklist-group-head"><span class="checklist-group-name">{{ group.category }}</span><span class="checklist-group-count">{{ group.passed }} of {{ group.checked }} met</span></div>
<div class="checklist-table">
{% for checklist_entry in group.entries %}
<div class="checklist-row">{% if checklist_entry.get("status") == "pass" %}<span class="checklist-status checklist-pass">&#10003; PASS</span>{% elif checklist_entry.get("status") == "fail" %}<span class="checklist-status checklist-fail">&#10007; FAIL</span>{% else %}<span class="checklist-status checklist-not-checked">&#9675; NOT CHECKED</span>{% endif %}<span class="checklist-label">{{ checklist_entry.get("label", "") }}</span><span class="checklist-measured">{{ checklist_entry.get("measured", "") }}</span></div>
{% endfor %}
</div>
{% endfor %}
{% endif %}
<div class="section-label">Priority</div>
<div class="first-fix"><h3>Fix this first</h3><p>{{ reports.en.first_fix }}</p></div>
<div class="section-label">What is fine</div>
<div class="fine-grid">{% for item in reports.en.whats_fine %}<span class="fine-chip"><span class="fine-check">&#10003;</span>{{ item }}</span>{% endfor %}</div>
</div>
<div id="report-es" style="display:none;">
<div class="section-label">Verdict</div>
<div class="verdict-band"><p class="verdict-text">{{ reports.es.verdict }}</p></div>
<div class="section-label">Recommendation</div>
<h3 class="section-title">Repair or rebuild</h3>
<div class="rec-layout">
{% set rec_es = facts.recommendation | string | upper %}
{% if rec_es == "REBUILD" %}<span class="rec-badge rec-rebuild">{{ rec_es }}</span>{% elif rec_es == "REPAIR" %}<span class="rec-badge rec-repair">{{ rec_es }}</span>{% else %}<span class="rec-badge rec-repair">{{ rec_es }}</span>{% endif %}
<div class="estimate-ledger">
<div class="estimate-row"><span class="estimate-label">Repair estimate</span><span class="estimate-value">${{ "%.2f"|format(facts.repair_total_low_usd) }} - ${{ "%.2f"|format(facts.repair_total_high_usd) }}</span></div>
<div class="estimate-row"><span class="estimate-label">Rebuild estimate</span><span class="estimate-value">${{ "%.2f"|format(facts.rebuild_low_usd) }} - ${{ "%.2f"|format(facts.rebuild_high_usd) }}</span></div>
</div>
</div>
<p class="rec-explain">{{ reports.es.repair_or_rebuild }}</p>
<div class="section-label">Findings</div>
{% set minor_es = namespace(count=0) %}
{% for finding in reports.es.findings %}{% if finding.severity != "SUPER_HIGH" and finding.severity != "MEDIUM" %}{% set minor_es.count = minor_es.count + 1 %}{% endif %}{% endfor %}
{% for finding in reports.es.findings %}
{% if finding.severity == "SUPER_HIGH" %}{% set sev_label = "Critical" %}{% set sev_class = "critical" %}{% elif finding.severity == "MEDIUM" %}{% set sev_label = "Important" %}{% set sev_class = "important" %}{% else %}{% set sev_label = "Minor" %}{% set sev_class = "minor" %}{% endif %}
{% if sev_class != "minor" %}
{% set check_name = finding.check if finding.check is defined and finding.check else "" %}
{% set fix_entry = fix_code.get(check_name) if fix_code is defined and fix_code and check_name else none %}
{% set ev_entry = evidence.get(check_name) if evidence is defined and evidence and check_name and evidence.get(check_name) else none %}
{% set proof_ns = namespace(lines=[]) %}
{% if proof_by_check is defined and proof_by_check and check_name and proof_by_check.get(check_name) %}{% set proof_ns.lines = proof_by_check.get(check_name) %}{% elif finding.proof is defined and finding.proof %}{% set proof_ns.lines = finding.proof %}{% elif facts is defined and facts and facts.get("findings") and facts.get("findings") is iterable and facts.get("findings") is not string %}{% for fact_item in facts.get("findings") %}{% if fact_item is mapping and fact_item.get("proof") and (fact_item.get("check") == check_name or fact_item.get("check_name") == check_name or fact_item.get("name") == check_name) %}{% set proof_ns.lines = fact_item.get("proof") %}{% endif %}{% endfor %}{% endif %}
{% if proof_ns.lines is string %}{% set proof_ns.lines = [proof_ns.lines] %}{% endif %}
<div class="finding-item sev-{{ sev_class }}{% if (ev_entry and ev_entry.get("image")) or proof_ns.lines %} has-evidence{% endif %}">
<div class="finding-num">{{ finding.num if finding.num is defined and finding.num else loop.index }}</div>
<div>
<div class="sev-line"><span class="sev-square"></span><span>{{ sev_label }}</span>{% if finding.category %}<span class="finding-category">{{ finding.category }}</span>{% endif %}</div>
<h3 class="finding-title">{{ finding.title }}</h3>
<p class="finding-plain">{{ finding.plain }}</p>
<div class="fix-panel"><strong>How to fix:</strong> {{ finding.fix_simple }}</div>
<div class="finding-foot"><span class="cost-chip">Rough cost ${{ "%.2f"|format(finding.cost_low_usd) }} - ${{ "%.2f"|format(finding.cost_high_usd) }}</span></div>
<details><summary>Technical detail</summary><p>{{ finding.fix_technical }}</p><p class="mono-fact">{{ finding.fact }}</p>{% if fix_entry and fix_entry.get("ok") %}<div class="fix-code-wrap"><span class="fix-code-label">Ready-to-paste fix written by Ember</span><span class="review-note">Review before use.</span><span class="fix-lang-tag">{{ fix_entry.get("language", "") }}</span><p class="fix-where">{{ fix_entry.get("where", "") }}</p><div class="fix-code-block-wrap"><pre class="fix-code-block">{{ fix_entry.get("code", "") }}</pre><button type="button" class="copy-btn" onclick="copyFixCode(this)">Copy</button></div></div>{% endif %}{% if ev_entry and ev_entry.get("image") and proof_ns.lines %}<div class="proof-detail"><span class="proof-label">Measured by code</span><div class="proof-lines">{% for proof_line in proof_ns.lines %}<span class="proof-line">{{ proof_line }}</span>{% endfor %}</div></div>{% endif %}</details>
</div>
{% if ev_entry and ev_entry.get("image") %}
<div class="evidence-box"><span class="evidence-label">Evidence</span><div class="img-frame evidence-frame"><img class="evidence-img" src="/shots/{{ audit_id }}/{{ ev_entry.get("image") }}" alt="Evidence" onclick="openLightbox(this.src)"></div>{% if ev_entry.get("caption") %}<p class="evidence-caption" onclick="openLightbox(this.previousElementSibling.firstElementChild.src)">{{ ev_entry.get("caption") }}</p>{% endif %}</div>
{% elif proof_ns.lines %}
<div class="evidence-box proof-slip"><span class="evidence-label">Measured by code</span><div class="proof-lines">{% for proof_line in proof_ns.lines %}<span class="proof-line">{{ proof_line }}</span>{% endfor %}</div></div>
{% endif %}
</div>
{% endif %}
{% endfor %}
{% if minor_es.count > 0 %}
<details class="minor-toggle"><summary>{{ minor_es.count }} minor items</summary>
{% for finding in reports.es.findings %}
{% if finding.severity == "SUPER_HIGH" %}{% set sev_label = "Critical" %}{% set sev_class = "critical" %}{% elif finding.severity == "MEDIUM" %}{% set sev_label = "Important" %}{% set sev_class = "important" %}{% else %}{% set sev_label = "Minor" %}{% set sev_class = "minor" %}{% endif %}
{% if sev_class == "minor" %}
{% set check_name = finding.check if finding.check is defined and finding.check else "" %}
{% set fix_entry = fix_code.get(check_name) if fix_code is defined and fix_code and check_name else none %}
{% set ev_entry = evidence.get(check_name) if evidence is defined and evidence and check_name and evidence.get(check_name) else none %}
{% set proof_ns = namespace(lines=[]) %}
{% if proof_by_check is defined and proof_by_check and check_name and proof_by_check.get(check_name) %}{% set proof_ns.lines = proof_by_check.get(check_name) %}{% elif finding.proof is defined and finding.proof %}{% set proof_ns.lines = finding.proof %}{% elif facts is defined and facts and facts.get("findings") and facts.get("findings") is iterable and facts.get("findings") is not string %}{% for fact_item in facts.get("findings") %}{% if fact_item is mapping and fact_item.get("proof") and (fact_item.get("check") == check_name or fact_item.get("check_name") == check_name or fact_item.get("name") == check_name) %}{% set proof_ns.lines = fact_item.get("proof") %}{% endif %}{% endfor %}{% endif %}
{% if proof_ns.lines is string %}{% set proof_ns.lines = [proof_ns.lines] %}{% endif %}
<div class="finding-item sev-{{ sev_class }}{% if (ev_entry and ev_entry.get("image")) or proof_ns.lines %} has-evidence{% endif %}">
<div class="finding-num">{{ finding.num if finding.num is defined and finding.num else loop.index }}</div>
<div>
<div class="sev-line"><span class="sev-square"></span><span>{{ sev_label }}</span>{% if finding.category %}<span class="finding-category">{{ finding.category }}</span>{% endif %}</div>
<h3 class="finding-title">{{ finding.title }}</h3>
<p class="finding-plain">{{ finding.plain }}</p>
<div class="fix-panel"><strong>How to fix:</strong> {{ finding.fix_simple }}</div>
<div class="finding-foot"><span class="cost-chip">Rough cost ${{ "%.2f"|format(finding.cost_low_usd) }} - ${{ "%.2f"|format(finding.cost_high_usd) }}</span></div>
<details><summary>Technical detail</summary><p>{{ finding.fix_technical }}</p><p class="mono-fact">{{ finding.fact }}</p>{% if fix_entry and fix_entry.get("ok") %}<div class="fix-code-wrap"><span class="fix-code-label">Ready-to-paste fix written by Ember</span><span class="review-note">Review before use.</span><span class="fix-lang-tag">{{ fix_entry.get("language", "") }}</span><p class="fix-where">{{ fix_entry.get("where", "") }}</p><div class="fix-code-block-wrap"><pre class="fix-code-block">{{ fix_entry.get("code", "") }}</pre><button type="button" class="copy-btn" onclick="copyFixCode(this)">Copy</button></div></div>{% endif %}{% if ev_entry and ev_entry.get("image") and proof_ns.lines %}<div class="proof-detail"><span class="proof-label">Measured by code</span><div class="proof-lines">{% for proof_line in proof_ns.lines %}<span class="proof-line">{{ proof_line }}</span>{% endfor %}</div></div>{% endif %}</details>
</div>
{% if ev_entry and ev_entry.get("image") %}
<div class="evidence-box"><span class="evidence-label">Evidence</span><div class="img-frame evidence-frame"><img class="evidence-img" src="/shots/{{ audit_id }}/{{ ev_entry.get("image") }}" alt="Evidence" onclick="openLightbox(this.src)"></div>{% if ev_entry.get("caption") %}<p class="evidence-caption" onclick="openLightbox(this.previousElementSibling.firstElementChild.src)">{{ ev_entry.get("caption") }}</p>{% endif %}</div>
{% elif proof_ns.lines %}
<div class="evidence-box proof-slip"><span class="evidence-label">Measured by code</span><div class="proof-lines">{% for proof_line in proof_ns.lines %}<span class="proof-line">{{ proof_line }}</span>{% endfor %}</div></div>
{% endif %}
</div>
{% endif %}
{% endfor %}
</details>
{% endif %}
<div class="section-label">Priority</div>
<div class="first-fix"><h3>Fix this first</h3><p>{{ reports.es.first_fix }}</p></div>
<div class="section-label">What is fine</div>
<div class="fine-grid">{% for item in reports.es.whats_fine %}<span class="fine-chip"><span class="fine-check">&#10003;</span>{{ item }}</span>{% endfor %}</div>
</div>
<div class="section-label">Visual review</div>
<h2 class="section-title">How it looks to a customer</h2>
<div class="exhibits-grid">
{% for item in facts.visual %}
{% if "390" in item.name or "1366" in item.name or item.width == 390 or item.width == 1366 or item.width == "390" or item.width == "1366" %}
{% set is_phone = ("390" in item.name or item.width == 390 or item.width == "390") %}
{% set is_desktop = ("1366" in item.name or item.width == 1366 or item.width == "1366") %}
<div class="shot{% if is_phone %} shot-phone{% endif %}{% if is_desktop %} shot-desktop{% endif %}">
<div class="img-frame{% if is_phone %} exhibit-frame-phone{% endif %}{% if is_desktop %} exhibit-frame-desktop{% endif %}"><img class="shot-img" src="/shots/{{ audit_id }}/{{ item.name }}.png" alt="{{ item.name }}" onclick="openLightbox(this.src)"></div>
{% if "390" in item.name or item.width == 390 or item.width == "390" %}<div class="shot-caption">On a phone</div>{% elif "1366" in item.name or item.width == 1366 or item.width == "1366" %}<div class="shot-caption">On a computer</div>{% else %}<div class="shot-caption">{{ item.name | replace("_", " ") | replace("x", " x ") | capitalize }}</div>{% endif %}
<div class="shot-meta"><span class="shot-score">{{ item.quality_score }}/10</span>{% if item.looks_broken %}<span class="broken-badge">LOOKS BROKEN</span>{% endif %}</div>
{% if item.votes %}<p class="votes-line mono">{{ item.votes | length }} independent looks by Ember: {{ item.votes | join(", ") }} (median shown)</p>{% endif %}
<p class="first-impression">{{ item.first_impression }}</p>
<details class="issues-details"><summary>{{ item.issues | length }} issues Ember saw</summary>
<ul class="issue-list">{% for issue in item.issues %}{% if issue.severity == "SUPER_HIGH" %}{% set issue_label = "Critical" %}{% set issue_class = "critical" %}{% elif issue.severity == "MEDIUM" %}{% set issue_label = "Important" %}{% set issue_class = "important" %}{% else %}{% set issue_label = "Minor" %}{% set issue_class = "minor" %}{% endif %}<li class="issue-item"><span class="sev-dot dot-{{ issue_class }}"></span><span><span class="issue-sev">{{ issue_label }}</span> {{ issue.what }}<span class="issue-where">{{ issue.where }}</span></span></li>{% endfor %}</ul>
</details>
</div>
{% endif %}
{% endfor %}
</div>
<details class="other-exhibits"><summary>Other screen sizes checked (4)</summary>
<div class="other-exhibits-grid">
{% for item in facts.visual %}
{% if not ("390" in item.name or "1366" in item.name or item.width == 390 or item.width == 1366 or item.width == "390" or item.width == "1366") %}
{% set friendly = item.name | replace("_", " ") | replace("x", " x ") | capitalize %}
<div class="shot">
<div class="img-frame other-exhibit-frame"><img class="shot-img" src="/shots/{{ audit_id }}/{{ item.name }}.png" alt="{{ friendly }}" onclick="openLightbox(this.src)"></div>
<div class="shot-caption">{{ friendly }}</div>
<div class="shot-meta"><span class="shot-score">{{ item.quality_score }}/10</span>{% if item.looks_broken %}<span class="broken-badge">LOOKS BROKEN</span>{% endif %}</div>
{% if item.votes %}<p class="votes-line mono">{{ item.votes | length }} independent looks by Ember: {{ item.votes | join(", ") }} (median shown)</p>{% endif %}
<p class="first-impression">{{ item.first_impression }}</p>
<details class="issues-details"><summary>{{ item.issues | length }} issues Ember saw</summary>
<ul class="issue-list">{% for issue in item.issues %}{% if issue.severity == "SUPER_HIGH" %}{% set issue_label = "Critical" %}{% set issue_class = "critical" %}{% elif issue.severity == "MEDIUM" %}{% set issue_label = "Important" %}{% set issue_class = "important" %}{% else %}{% set issue_label = "Minor" %}{% set issue_class = "minor" %}{% endif %}<li class="issue-item"><span class="sev-dot dot-{{ issue_class }}"></span><span><span class="issue-sev">{{ issue_label }}</span> {{ issue.what }}<span class="issue-where">{{ issue.where }}</span></span></li>{% endfor %}</ul>
</details>
</div>
{% endif %}
{% endfor %}
</div>
</details>
<details class="run-details"><summary>How this inspection was run</summary>
<div class="stats-grid">
<div class="stat-tile"><div class="stat-num">{{ "%.2f"|format(elapsed_seconds) }}</div><div class="stat-label">Total seconds</div></div>
<div class="stat-tile"><div class="stat-num">${{ "%.4f"|format(ember_cost_usd) }}</div><div class="stat-label">Ember cost in USD</div></div>
<div class="stat-tile"><div class="stat-num">{{ ember_calls }}</div><div class="stat-label">Ember calls</div></div>
<div class="stat-tile"><div class="stat-num stat-num-model">{{ model }}</div><div class="stat-label">Model</div></div>
</div>
{% if browser_facts %}<p class="mono mono-fact">Measured in a real browser: first view in {{ browser_facts.get("lcp_seconds", "") }} s, fully loaded in {{ browser_facts.get("load_seconds", "") }} s, {{ browser_facts.get("requests_total", "") }} requests, {{ browser_facts.get("transfer_kb", "") }} KB</p>{% endif %}
<div class="step-labels"><span>Measure: {{ "%.2f"|format(step_measure) }} seconds</span><span>Vision: {{ "%.2f"|format(step_vision) }} seconds</span><span>Report: {{ "%.2f"|format(step_report) }} seconds</span>{% if has_step_verify %}<span>Verify: {{ "%.2f"|format(step_verify) }} seconds</span>{% endif %}</div>
{% set ver_en_run = verification.get("en") if verification is defined and verification else none %}
{% if ver_en_run and ver_en_run.get("ok") %}
{% if ver_en_run.get("faithful") %}
<div class="verify-banner"><span class="verify-line verify-green">&#10003; Fact-checked by Ember: {{ ver_en_run.get("checked_claims", 0) }} claims checked, 0 unsupported</span></div>
{% else %}
<div class="verify-banner"><span class="verify-line verify-amber">&#10003; Fact-check by Ember: {{ (ver_en_run.get("violations") or []) | length }} claims flagged</span><details class="verify-details"><summary>Violations</summary><ul>{% for violation in (ver_en_run.get("violations") or []) %}<li>{{ violation }}</li>{% endfor %}</ul></details></div>
{% endif %}
{% endif %}
{% set ver_es_run = verification.get("es") if verification is defined and verification else none %}
{% if ver_es_run and ver_es_run.get("ok") %}
{% if ver_es_run.get("faithful") %}
<div class="verify-banner"><span class="verify-line verify-green">&#10003; Fact-checked by Ember: {{ ver_es_run.get("checked_claims", 0) }} claims checked, 0 unsupported</span></div>
{% else %}
<div class="verify-banner"><span class="verify-line verify-amber">&#10003; Fact-check by Ember: {{ (ver_es_run.get("violations") or []) | length }} claims flagged</span><details class="verify-details"><summary>Violations</summary><ul>{% for violation in (ver_es_run.get("violations") or []) %}<li>{{ violation }}</li>{% endfor %}</ul></details></div>
{% endif %}
{% endif %}
{% if facts.not_checked %}
<div class="section-label">Not checked this time</div>
<div class="not-checked-list">{% for entry in facts.not_checked %}<span class="muted-chip">{{ entry.check }}: {{ entry.reason }}</span>{% endfor %}</div>
{% endif %}
<div class="section-label">Raw data</div>
<details class="raw-panel"><summary>Measured facts (raw JSON from code)</summary><pre>{{ facts_json }}</pre><p><a href="/facts/{{ audit_id }}">Measured facts JSON</a></p></details>
</details>
<footer><p>Repair costs are rough market estimates, not a quote. Every measurement in this report was taken by code; Muse Ember judged what it saw and wrote the explanations.</p></footer>
</div>
<div id="lightbox" onclick="closeLightbox()">
<div class="lightbox-inner">
<img id="lightbox-img" class="lightbox-img" src="" alt="Screenshot">
<p class="lightbox-hint">Click or press Escape to close &times;</p>
</div>
</div>
<script>
var dateEl = document.getElementById("report-date");
if (dateEl) { var months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]; var now = new Date(); dateEl.textContent = now.getDate() + " " + months[now.getMonth()] + " " + now.getFullYear(); }
function showLang(lang) {
  document.getElementById("report-en").style.display = lang === "en" ? "block" : "none";
  document.getElementById("report-es").style.display = lang === "es" ? "block" : "none";
  document.getElementById("btn-en").className = lang === "en" ? "active" : "";
  document.getElementById("btn-es").className = lang === "es" ? "active" : "";
}
function toggleDetails(d, body) {
  if (d.dataset.animating) { return; }
  d.dataset.animating = "1";
  if (d.open) {
    var h = body.offsetHeight;
    body.style.transition = "height 200ms ease, opacity 200ms ease";
    body.style.height = h + "px";
    body.style.opacity = "1";
    body.getBoundingClientRect();
    body.style.height = "0px";
    body.style.opacity = "0";
    setTimeout(function() { d.removeAttribute("open"); body.style.height = ""; body.style.opacity = ""; body.style.transition = ""; delete d.dataset.animating; }, 200);
  } else {
    d.setAttribute("open", "");
    body.style.transition = "none";
    body.style.height = "0px";
    body.style.opacity = "0";
    body.getBoundingClientRect();
    var target = body.scrollHeight;
    body.style.transition = "height 200ms ease, opacity 200ms ease";
    body.style.height = target + "px";
    body.style.opacity = "1";
    setTimeout(function() { body.style.height = ""; body.style.opacity = ""; body.style.transition = ""; delete d.dataset.animating; }, 200);
  }
}
function setupDetails() {
  var all = document.querySelectorAll("details");
  for (var i = 0; i < all.length; i++) {
    (function(d) {
      var summary = null;
      for (var j = 0; j < d.children.length; j++) { if (d.children[j].tagName === "SUMMARY") { summary = d.children[j]; break; } }
      if (!summary) { return; }
      var body = document.createElement("div");
      body.className = "details-anim";
      var node = summary.nextSibling;
      while (node) { var nxt = node.nextSibling; body.appendChild(node); node = nxt; }
      d.appendChild(body);
      summary.addEventListener("click", function(e) { e.preventDefault(); toggleDetails(d, body); });
    })(all[i]);
  }
}
setupDetails();
function fallbackCopy(text) {
  var ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand("copy"); } catch (e) {}
  document.body.removeChild(ta);
}
function copyFixCode(btn) {
  var block = btn.parentElement;
  var pre = block ? block.querySelector("pre") : null;
  var text = pre ? pre.textContent : "";
  function done() {
    btn.textContent = "Copied";
    setTimeout(function() { btn.textContent = "Copy"; }, 1500);
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done).catch(function() { fallbackCopy(text); done(); });
  } else {
    fallbackCopy(text);
    done();
  }
}
function openLightbox(src) {
  var lb = document.getElementById("lightbox");
  document.getElementById("lightbox-img").src = src;
  lb.className = "open";
  lb.style.display = "block";
}
function closeLightbox() {
  var lb = document.getElementById("lightbox");
  lb.className = "";
  lb.style.display = "none";
}
document.addEventListener("keydown", function(e) { if (e.key === "Escape") { closeLightbox(); } });
</script>
</body>
</html>"""


def _safe_float(value):
    try:
        return float(value)
    except Exception:
        return 0.0


def _safe_int(value):
    try:
        return int(value)
    except Exception:
        return 0


def _build_context(result):
    try:
        if not isinstance(result, dict):
            result = {}
        facts = result.get("facts")
        if not isinstance(facts, dict):
            facts = {}
        reports = result.get("reports")
        if not isinstance(reports, dict):
            reports = {}
        en = reports.get("en")
        if not isinstance(en, dict):
            en = {}
        es = reports.get("es")
        if not isinstance(es, dict):
            es = {}
        step = result.get("step_seconds")
        if not isinstance(step, dict):
            step = {}
        has_step_verify = "verify" in step and step.get("verify") is not None
        step_verify = _safe_float(step.get("verify", 0.0)) if has_step_verify else 0.0
        facts.setdefault("visual", [])
        if not isinstance(facts.get("visual"), list):
            facts["visual"] = []
        for visual_item in facts["visual"]:
            if isinstance(visual_item, dict):
                if not isinstance(visual_item.get("issues"), list):
                    visual_item["issues"] = []
        facts.setdefault("not_checked", [])
        if not isinstance(facts.get("not_checked"), list):
            facts["not_checked"] = []
        checklist_raw = facts.get("checklist", result.get("checklist", []))
        if checklist_raw is None:
            checklist_raw = []
        if not isinstance(checklist_raw, list):
            checklist_raw = []
        checklist = []
        for entry in checklist_raw:
            if isinstance(entry, dict):
                status_value = str(entry.get("status", "") or "").strip().lower()
                checklist.append({"label": str(entry.get("label", "") or ""), "status": status_value, "measured": str(entry.get("measured", "") or ""), "severity": str(entry.get("severity", "") or ""), "category": str(entry.get("category", "") or "")})
            else:
                checklist.append({"label": str(entry), "status": "not_checked", "measured": "", "severity": "", "category": ""})
        facts["checklist"] = checklist
        bot_wall_raw = facts.get("bot_wall", result.get("bot_wall", {}))
        if not isinstance(bot_wall_raw, dict):
            bot_wall_raw = {}
        bot_wall = {"detected": bool(bot_wall_raw.get("detected", False)), "reason": str(bot_wall_raw.get("reason", "") or "")}
        facts["bot_wall"] = bot_wall
        more_pages_raw = result.get("more_pages")
        more_pages = {"links_found": 0, "pages": []}
        if isinstance(more_pages_raw, dict):
            more_pages["links_found"] = _safe_int(more_pages_raw.get("links_found", 0))
            pages_raw = more_pages_raw.get("pages", [])
            if not isinstance(pages_raw, list):
                pages_raw = []
            pages_list = []
            for page_entry in pages_raw:
                if isinstance(page_entry, dict):
                    issues_raw = page_entry.get("issues", [])
                    if issues_raw is None:
                        issues_raw = []
                    if isinstance(issues_raw, str):
                        issues_raw = [issues_raw]
                    if not isinstance(issues_raw, list):
                        issues_raw = [issues_raw]
                    normalized_issues = []
                    for issue_entry in issues_raw:
                        if isinstance(issue_entry, dict):
                            normalized_issues.append({"severity": str(issue_entry.get("severity", "") or ""), "what": str(issue_entry.get("what", "") or ""), "where": str(issue_entry.get("where", "") or "")})
                        else:
                            normalized_issues.append({"severity": "", "what": str(issue_entry), "where": ""})
                    try:
                        quality_score_value = int(float(page_entry.get("quality_score", 0)))
                    except Exception:
                        quality_score_value = 0
                    search_desc_value = None
                    desc_candidates = ("has_search_description", "search_description_present", "has_meta_description", "meta_description_present", "has_description", "description_present", "has_search_desc", "search_description", "meta_description", "description", "has_meta_desc")
                    desc_found = False
                    for cand in desc_candidates:
                        if cand in page_entry:
                            desc_found = True
                            raw_desc = page_entry.get(cand)
                            if isinstance(raw_desc, bool):
                                search_desc_value = raw_desc
                            elif isinstance(raw_desc, (int, float)):
                                search_desc_value = bool(raw_desc)
                            elif isinstance(raw_desc, str):
                                low_desc = raw_desc.strip().lower()
                                if low_desc in ("yes", "true", "present", "found", "1", "y"):
                                    search_desc_value = True
                                elif low_desc in ("missing", "no", "false", "absent", "0", "n", ""):
                                    search_desc_value = False
                                else:
                                    search_desc_value = bool(raw_desc.strip())
                            else:
                                search_desc_value = bool(raw_desc)
                            break
                    if not desc_found:
                        for key_name, key_value in page_entry.items():
                            if "description" in str(key_name).lower():
                                desc_found = True
                                if isinstance(key_value, bool):
                                    search_desc_value = key_value
                                elif isinstance(key_value, str):
                                    search_desc_value = bool(key_value.strip())
                                else:
                                    search_desc_value = bool(key_value)
                                break
                    main_headings_value = None
                    headings_candidates = ("main_headings", "main_headings_count", "main_heading_count", "num_main_headings", "h1_count", "heading_count", "headings_count", "main_headings_num", "h1s_count", "main_headings_number")
                    headings_found = False
                    for cand in headings_candidates:
                        if cand in page_entry:
                            headings_found = True
                            raw_head = page_entry.get(cand)
                            if isinstance(raw_head, bool):
                                main_headings_value = int(raw_head)
                            elif isinstance(raw_head, (list, tuple, dict)):
                                main_headings_value = len(raw_head)
                            elif isinstance(raw_head, (int, float)):
                                main_headings_value = int(raw_head)
                            elif isinstance(raw_head, str):
                                try:
                                    main_headings_value = int(float(raw_head.strip()))
                                except Exception:
                                    main_headings_value = None
                            else:
                                main_headings_value = None
                            break
                    if not headings_found:
                        for key_name, key_value in page_entry.items():
                            if "heading" in str(key_name).lower() or str(key_name).lower() in ("h1", "h1s", "headings"):
                                headings_found = True
                                if isinstance(key_value, (list, tuple, dict)):
                                    main_headings_value = len(key_value)
                                elif isinstance(key_value, bool):
                                    main_headings_value = int(key_value)
                                elif isinstance(key_value, (int, float)):
                                    main_headings_value = int(key_value)
                                elif isinstance(key_value, str):
                                    try:
                                        main_headings_value = int(float(key_value.strip()))
                                    except Exception:
                                        main_headings_value = None
                                break
                    content_issues_list = []
                    raw_content = None
                    content_found = False
                    content_candidates = ("content_issues", "contentIssues", "content_problems", "text_issues", "content_issue_list")
                    for cand in content_candidates:
                        if cand in page_entry:
                            raw_content = page_entry.get(cand)
                            content_found = True
                            break
                    if content_found and raw_content is not None:
                        if isinstance(raw_content, dict):
                            raw_content = [raw_content]
                        if isinstance(raw_content, str):
                            raw_content = [raw_content]
                        if isinstance(raw_content, list):
                            for content_item in raw_content:
                                if isinstance(content_item, dict):
                                    quote_value = content_item.get("quote") or content_item.get("quoted") or content_item.get("quoted_words") or content_item.get("quoted_text") or content_item.get("words") or content_item.get("text") or content_item.get("excerpt") or content_item.get("snippet") or content_item.get("evidence") or ""
                                    problem_value = content_item.get("problem") or content_item.get("issue") or content_item.get("description") or content_item.get("what") or content_item.get("detail") or content_item.get("message") or content_item.get("problem_text") or ""
                                    if not problem_value and content_item.get("text") and content_item.get("quote"):
                                        problem_value = ""
                                    content_issues_list.append({"quote": str(quote_value), "problem": str(problem_value)})
                                else:
                                    content_issues_list.append({"quote": "", "problem": str(content_item)})
                    pages_list.append({
                        "url": str(page_entry.get("url", "") or ""),
                        "reason": str(page_entry.get("reason", "") or ""),
                        "http_status": _safe_int(page_entry.get("http_status", 0)),
                        "horizontal_overflow": bool(page_entry.get("horizontal_overflow", False)),
                        "image": str(page_entry.get("image", "") or ""),
                        "ok": bool(page_entry.get("ok", False)),
                        "looks_broken": bool(page_entry.get("looks_broken", False)),
                        "quality_score": quality_score_value,
                        "first_impression": str(page_entry.get("first_impression", "") or ""),
                        "issues": normalized_issues,
                        "search_description_present": search_desc_value,
                        "has_search_description": search_desc_value,
                        "has_meta_description": search_desc_value,
                        "main_headings_count": main_headings_value,
                        "main_headings": main_headings_value,
                        "h1_count": main_headings_value,
                        "content_issues": content_issues_list,
                    })
            more_pages["pages"] = pages_list
        checklist_pass = 0
        checklist_checked = 0
        for entry in checklist:
            if entry.get("status") == "pass":
                checklist_pass += 1
            if entry.get("status") != "not_checked":
                checklist_checked += 1
        category_groups = []
        group_index = {}
        for entry in checklist:
            cat_name = str(entry.get("category", "") or "").strip() or "General"
            if cat_name not in group_index:
                group_entry = {"category": cat_name, "passed": 0, "checked": 0, "entries": []}
                group_index[cat_name] = group_entry
                category_groups.append(group_entry)
            group_entry = group_index[cat_name]
            group_entry["entries"].append(entry)
            if entry.get("status") == "pass":
                group_entry["passed"] += 1
            if entry.get("status") != "not_checked":
                group_entry["checked"] += 1
        for group_entry in category_groups:
            checked_value = group_entry["checked"]
            passed_value = group_entry["passed"]
            group_entry["pct"] = int(round((100.0 * passed_value / checked_value) if checked_value else 0.0))
            group_entry["share"] = (passed_value / checked_value) if checked_value else 0.0
        scoreboard = {"passed": checklist_pass, "checked": checklist_checked, "categories": category_groups}
        shopper_raw = result.get("shopper")
        shopper = {"ran": False, "goal": "", "reached_goal": False, "evidence": "", "evidence_verified": False, "stuck_reason": "", "steps_taken": 0, "steps": []}
        if isinstance(shopper_raw, dict):
            steps_raw = shopper_raw.get("steps", [])
            if steps_raw is None:
                steps_raw = []
            if not isinstance(steps_raw, list):
                steps_raw = [steps_raw]
            steps_list = []
            for idx, step_entry in enumerate(steps_raw):
                if isinstance(step_entry, dict):
                    n_value = step_entry.get("n", idx + 1)
                    try:
                        n_value = int(n_value)
                    except Exception:
                        n_value = idx + 1
                    steps_list.append({"n": n_value, "action": str(step_entry.get("action", "") or ""), "url": str(step_entry.get("url", "") or ""), "image": str(step_entry.get("image", "") or "")})
                else:
                    steps_list.append({"n": idx + 1, "action": str(step_entry), "url": "", "image": ""})
            if "steps_taken" in shopper_raw and shopper_raw.get("steps_taken") is not None and str(shopper_raw.get("steps_taken")) != "":
                steps_taken_value = _safe_int(shopper_raw.get("steps_taken"))
            else:
                steps_taken_value = len(steps_list)
            shopper = {"ran": bool(shopper_raw.get("ran", False)), "goal": str(shopper_raw.get("goal", "") or ""), "reached_goal": bool(shopper_raw.get("reached_goal", False)), "evidence": str(shopper_raw.get("evidence", "") or ""), "evidence_verified": bool(shopper_raw.get("evidence_verified", False)), "stuck_reason": str(shopper_raw.get("stuck_reason", "") or ""), "steps_taken": steps_taken_value, "steps": steps_list}
        for key in ("repair_total_low_usd", "repair_total_high_usd", "rebuild_low_usd", "rebuild_high_usd"):
            facts[key] = _safe_float(facts.get(key, 0.0))
        for report in (en, es):
            if not isinstance(report.get("findings"), list):
                report["findings"] = []
            for finding_idx, finding in enumerate(report["findings"]):
                if isinstance(finding, dict):
                    finding["cost_low_usd"] = _safe_float(finding.get("cost_low_usd", 0.0))
                    finding["cost_high_usd"] = _safe_float(finding.get("cost_high_usd", 0.0))
                    finding["category"] = str(finding.get("category", "") or "")
                    finding["num"] = finding_idx + 1
                    check_value = finding.get("check")
                    if check_value is None:
                        check_value = finding.get("check_name")
                    if check_value is None:
                        check_value = finding.get("name")
                    finding["check"] = str(check_value) if check_value is not None else ""
            if not isinstance(report.get("whats_fine"), list):
                report["whats_fine"] = []
        reports["en"] = en
        reports["es"] = es
        result["facts"] = facts
        result["reports"] = reports
        fix_code_raw = result.get("fix_code")
        fix_code = {}
        if isinstance(fix_code_raw, dict):
            for key, value in fix_code_raw.items():
                if isinstance(value, dict):
                    fix_code[str(key)] = {
                        "ok": bool(value.get("ok", False)),
                        "language": str(value.get("language", "")),
                        "code": str(value.get("code", "")),
                        "where": str(value.get("where", "")),
                    }
                else:
                    fix_code[str(key)] = {"ok": False, "language": "", "code": "", "where": ""}
        verification_raw = result.get("verification")
        verification = {}
        if isinstance(verification_raw, dict):
            for lang_key in ("en", "es"):
                value = verification_raw.get(lang_key)
                if isinstance(value, dict):
                    violations = value.get("violations", [])
                    if violations is None:
                        violations = []
                    if isinstance(violations, str):
                        violations = [violations]
                    if not isinstance(violations, list):
                        violations = [violations]
                    verification[lang_key] = {
                        "ok": bool(value.get("ok", False)),
                        "faithful": bool(value.get("faithful", False)),
                        "checked_claims": _safe_int(value.get("checked_claims", 0)),
                        "violations": violations,
                    }
        evidence_raw = result.get("evidence")
        evidence = {}
        if isinstance(evidence_raw, dict):
            for key, value in evidence_raw.items():
                if isinstance(value, dict):
                    evidence[str(key)] = {
                        "image": str(value.get("image", "") or ""),
                        "marked": value.get("marked", ""),
                        "caption": str(value.get("caption", "") or ""),
                    }
        proof_by_check = {}
        try:
            findings_source = None
            if isinstance(facts.get("findings"), (list, dict)):
                findings_source = facts.get("findings")
            elif isinstance(result.get("findings"), (list, dict)):
                findings_source = result.get("findings")
            elif isinstance(facts.get("finding"), (list, dict)):
                findings_source = facts.get("finding")
            def _norm_proof(value):
                if value is None:
                    return []
                if isinstance(value, str):
                    return [value] if value.strip() else []
                if isinstance(value, (list, tuple)):
                    out_lines = []
                    for item in value:
                        text_value = str(item)
                        if text_value.strip():
                            out_lines.append(text_value)
                    return out_lines
                text_value = str(value)
                return [text_value] if text_value.strip() else []
            if isinstance(findings_source, dict):
                for key, value in findings_source.items():
                    if isinstance(value, dict):
                        lines_value = _norm_proof(value.get("proof", value.get("proof_lines", [])))
                        if lines_value:
                            proof_by_check[str(key)] = lines_value
                    elif isinstance(value, (list, tuple, str)):
                        lines_value = _norm_proof(value)
                        if lines_value:
                            proof_by_check[str(key)] = lines_value
            elif isinstance(findings_source, list):
                for entry in findings_source:
                    if isinstance(entry, dict):
                        check_value = entry.get("check") or entry.get("check_name") or entry.get("name") or entry.get("id") or ""
                        if check_value:
                            lines_value = _norm_proof(entry.get("proof", entry.get("proof_lines", [])))
                            if lines_value:
                                proof_by_check[str(check_value)] = lines_value
            for report in (en, es):
                if isinstance(report.get("findings"), list):
                    for finding in report["findings"]:
                        if isinstance(finding, dict) and finding.get("proof"):
                            lines_value = _norm_proof(finding.get("proof"))
                            check_value = finding.get("check")
                            if lines_value:
                                finding["proof"] = lines_value
                                if check_value and str(check_value) not in proof_by_check:
                                    proof_by_check[str(check_value)] = lines_value
        except Exception:
            if not isinstance(proof_by_check, dict):
                proof_by_check = {}
        try:
            facts_json = json.dumps(facts, indent=2, ensure_ascii=True)
        except Exception:
            facts_json = "{}"
        browser_raw = None
        browser_keys = ("lcp_seconds", "load_seconds", "requests_total", "transfer_kb")
        for container_key in ("browser", "browser_measurements", "browser_facts", "performance", "browser_performance", "measured_browser", "browser_measure"):
            candidate = None
            if isinstance(facts.get(container_key), dict):
                candidate = facts.get(container_key)
            elif isinstance(result.get(container_key), dict):
                candidate = result.get(container_key)
            if isinstance(candidate, dict) and any(k in candidate for k in browser_keys):
                browser_raw = candidate
                break
        if browser_raw is None and all(k in facts for k in browser_keys):
            browser_raw = facts
        def _fmt_browser(value):
            if isinstance(value, bool):
                return str(value)
            if isinstance(value, int):
                return str(value)
            if isinstance(value, float):
                text_value = ("%.10f" % value).rstrip("0").rstrip(".")
                return text_value if text_value else "0"
            return str(value).strip()
        browser_facts = {}
        if isinstance(browser_raw, dict):
            has_all = True
            for browser_key in browser_keys:
                if browser_key not in browser_raw or browser_raw.get(browser_key) is None or str(browser_raw.get(browser_key)).strip() == "":
                    has_all = False
                    break
            if has_all:
                browser_facts = {
                    "lcp_seconds": _fmt_browser(browser_raw.get("lcp_seconds")),
                    "load_seconds": _fmt_browser(browser_raw.get("load_seconds")),
                    "requests_total": _fmt_browser(browser_raw.get("requests_total")),
                    "transfer_kb": _fmt_browser(browser_raw.get("transfer_kb")),
                }
        context = {
            "result": result,
            "audit_id": str(result.get("audit_id", "")),
            "url": str(result.get("url", "")),
            "elapsed_seconds": _safe_float(result.get("elapsed_seconds", 0.0)),
            "ember_cost_usd": _safe_float(result.get("ember_cost_usd", 0.0)),
            "ember_calls": _safe_int(result.get("ember_calls", 0)),
            "model": str(result.get("model", "")),
            "step_measure": _safe_float(step.get("measure", 0.0)),
            "step_vision": _safe_float(step.get("vision", 0.0)),
            "step_report": _safe_float(step.get("report", 0.0)),
            "step_verify": step_verify,
            "has_step_verify": has_step_verify,
            "fix_code": fix_code,
            "verification": verification,
            "evidence": evidence,
            "proof_by_check": proof_by_check,
            "proof": proof_by_check,
            "facts": facts,
            "facts_json": facts_json,
            "reports": reports,
            "checklist": checklist,
            "checklist_pass": checklist_pass,
            "checklist_checked": checklist_checked,
            "bot_wall": bot_wall,
            "more_pages": more_pages,
            "scoreboard": scoreboard,
            "checklist_groups": category_groups,
            "shopper": shopper,
            "browser_facts": browser_facts,
            "browser": browser_facts,
        }
        return context
    except Exception:
        empty_facts = {"visual": [], "not_checked": [], "recommendation": "", "repair_total_low_usd": 0.0, "repair_total_high_usd": 0.0, "rebuild_low_usd": 0.0, "rebuild_high_usd": 0.0, "checklist": [], "bot_wall": {"detected": False, "reason": ""}}
        empty_report = {"verdict": "", "findings": [], "whats_fine": [], "first_fix": "", "repair_or_rebuild": ""}
        return {"result": {}, "audit_id": "", "url": "", "elapsed_seconds": 0.0, "ember_cost_usd": 0.0, "ember_calls": 0, "model": "", "step_measure": 0.0, "step_vision": 0.0, "step_report": 0.0, "step_verify": 0.0, "has_step_verify": False, "fix_code": {}, "verification": {}, "evidence": {}, "proof_by_check": {}, "proof": {}, "facts": empty_facts, "facts_json": "{}", "reports": {"en": empty_report, "es": empty_report}, "checklist": [], "checklist_pass": 0, "checklist_checked": 0, "bot_wall": {"detected": False, "reason": ""}, "more_pages": {"links_found": 0, "pages": []}, "scoreboard": {"passed": 0, "checked": 0, "categories": []}, "checklist_groups": [], "shopper": {"ran": False, "goal": "", "reached_goal": False, "evidence": "", "evidence_verified": False, "stuck_reason": "", "steps_taken": 0, "steps": []}, "browser_facts": {}, "browser": {}}


@app.route("/")
def index():
    try:
        return render_template_string(START_TEMPLATE, error="")
    except Exception:
        return make_response("Website QA Auditor Lite", 500)


@app.route("/audit", methods=["POST"])
def audit():
    try:
        url = request.form.get("url", "")
        if url is None:
            url = ""
        url = str(url).strip()
        if not url or len(url) > 2000:
            return render_template_string(START_TEMPLATE, error="Please enter a URL with at most 2000 characters.")
        allowed, reason = check_url(url)
        if not allowed:
            return render_template_string(START_TEMPLATE, error="This address cannot be audited: " + str(reason))
        result = run_audit(url)
        context = _build_context(result)
        return render_template_string(REPORT_TEMPLATE, **context)
    except Exception:
        try:
            return render_template_string(START_TEMPLATE, error="Audit failed. Please try again.")
        except Exception:
            return make_response("Website QA Auditor Lite", 500)


@app.route("/shots/<audit_id>/<filename>")
def shot(audit_id, filename):
    try:
        pattern = r"^[A-Za-z0-9_.-]+$"
        if not re.match(pattern, str(audit_id)) or not re.match(pattern, str(filename)):
            return make_response("Not found", 404)
        base = os.path.join(str(RUNS_DIR), str(audit_id))
        return send_from_directory(base, filename)
    except Exception:
        return make_response("Not found", 404)


@app.route("/facts/<audit_id>")
def facts(audit_id):
    try:
        pattern = r"^[A-Za-z0-9_.-]+$"
        if not re.match(pattern, str(audit_id)):
            return make_response("Not found", 404)
        base = os.path.join(str(RUNS_DIR), str(audit_id))
        path = os.path.join(base, "measured_facts.json")
        if not os.path.isfile(path):
            return make_response("Not found", 404)
        return send_from_directory(base, "measured_facts.json")
    except Exception:
        return make_response("Not found", 404)


@app.route("/demo-broken/")
@app.route("/demo-broken/<path:name>")
def demo_broken(name="index.html"):
    try:
        if not name:
            name = "index.html"
        demo_dir = Path(__file__).resolve().parent / "demo_sites" / "broken"
        target = demo_dir / name
        if not target.is_file():
            return make_response("Not found", 404)
        return send_from_directory(str(demo_dir), name)
    except Exception:
        return make_response("Not found", 404)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5055, debug=False, threaded=True)
