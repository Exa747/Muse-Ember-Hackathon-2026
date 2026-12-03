# Website QA Auditor Lite

A professional website audit in one to three minutes for 4 to 20 cents, readable by the owner and checkable by a developer.

Built by Rodrigo Landa of [Metrolux Solutions Inc](https://metrolux.net) as a solo entry for the Muse Ember Hackathon, December 2026.

Demo video: https://youtu.be/tHzzVGFsk0Q

## What it is

A proof of concept. Paste a website address into a web app (local for the demo) and the tool inspects the site: code measures everything that can be measured, and Muse Ember does what code cannot. It looks at the pages, uses the site like a visitor, reads the content, weighs what matters and writes the report. The result is one page with a grade at the top, the problems that matter most right under it, evidence for every finding, and the full technical detail one click away. Every report is produced in English and Spanish.

## Why it exists

Metrolux Solutions Inc audits small-business websites as part of its work, and publishes some of them in its [knowledge base](https://it.metrolux.net/knowledgebase/reports/). Until now that process was a mix of manual checks and written guidelines to check. It had never been turned into a single tool; formalizing it into an actual application that works as a first pre-screen was the natural next step.

A first-pass audit would take from 30 minutes to a day or two depending on complexity. This tool does a comparable first pass in one to three minutes. Most small businesses never get an audit at all, and the ones that do often cannot read it, so the report is written for the owner first and for the developer second.

Nothing was reused from Metrolux's internal tooling. Everything in this repository was built from scratch during the hackathon.

## Who it is for

In its current state: technical people, and in particular managed service providers and agencies that look at many client sites. It can be used as it is to get a first read on a site, taken as the core of an internal tool that sits at the start of an audit process, or developed into a full consumer-facing product.

If it were taken to production: business owners. The natural form is a self-service web app where an owner checks a site and gets a first exploratory report, possibly free given what one audit costs to run. In this repository the only model is Muse Ember. Every model call goes through one file (ember_client.py) and the key is supplied by whoever runs it, which is what would make a bring-your-own-key version a small change.

## The rule

Code measures and Muse Ember judges. Every number in a report is measured or assigned by code, and what Ember says is checked by code wherever it can be. Ember, wherever possible, doesn't invent findings.

## What a report contains

Top to bottom:

1. One overall grade as a stamp (FAILING, AT RISK, NEEDS WORK, GOOD, EXCELLENT) with a one-sentence headline.
2. The few findings Ember judges to carry the most weight, each with evidence.
3. Everything that is wrong, critical first, each with a plain explanation, how to fix it, a rough cost, and an expandable technical detail with a ready-to-paste code fix.
4. Keep, repair or rebuild, with cost ranges.
5. How Ember tested the site.
6. The full checklist by category.
7. What works, last.

Every finding is labelled "Found statically by the tool" or "Found dynamically by Muse Ember", and the list can be filtered by either.

Every finding has evidence: a zoomed photograph with the offending parts outlined in red where the problem can be photographed, otherwise an evidence card that Ember draws as an SVG diagram from the measured values. Code rejects a drawing that contains anything unsafe or a number that was not measured.

## How an audit runs

1. Quiet measuring. Code measures the site with no AI, in a real headless Chromium browser and over the network, before any heavy work starts so that speed figures are not distorted (checks_http.py, checks_browser.py, checks_seo.py, checks_trust.py, tls_check.py, software.py, wordpress.py, sitewide.py, pagespeed.py, botwall.py).
2. Ember works out what kind of site it is and what a visitor comes to do (site_profile.py).
3. The browser work, all at the same time: six screenshots are taken (checks_render.py) and judged by Ember (vision.py); Ember explores the site in one session with memory (explorer.py); Ember reads the page, the privacy policy and a second-language edition (content_review.py, reading_extra.py); for a store, Ember reads the whole catalog (catalog.py).
4. Code turns the measurements into findings, a checklist and a grade (findings.py, findings_extra.py, findings_pro.py, grade.py).
5. All at the same time: Ember picks the findings that matter most (priority.py), writes the report in English and Spanish (report.py), writes a code fix per finding (fixes.py), draws the evidence cards in both languages (evidence_cards.py) and translates every remaining line of the report into Spanish (translate.py), while code photographs each problem (evidence.py).
6. Ember fact-checks both reports against the measured facts (verify.py).

## What code measures

85 requirements, with no AI, in categories such as Security, Mobile, Look and feel, Speed, Getting in touch, Links, Accessibility, Search, Privacy, Trust, Reliability, Content and Catalog. Examples:

- What the secure address really does: an expired, self-signed or wrong-name certificate.
- Forms that send personal information unencrypted.
- Security headers, software past end of life, WordPress core and plugin versions against current releases.
- Advertising and analytics services contacted before any consent choice.
- First view time on a simulated slow phone, server response time across sampled pages, layout shift.
- Dead links, dead downloadable documents, buttons that lead nowhere.
- Sideways scrolling, tiny text and tap targets, unnamed controls, low contrast.
- Titles, search descriptions, headings, structured data, robots rules and sitemap.
- SPF, DMARC and DKIM records, mail domains that cannot receive mail, domain expiry.
- Leftovers from a test server, and bot wall detection.

## What Ember does on its own

All of it through the Meta Model API:

1. **Classifies.** Ember works out what kind of site it is (business, store, personal, blog, organization, application) and what a visitor comes to do, so the inspection does not demand things that do not belong on that kind of site.
2. **Explores.** One continuous session with memory, driving a real browser on a phone screen through tool calls. Ember keeps a running ledger of what it learns, decides which pages and how many are worth opening, judges each page knowing what the site is, and withdraws an earlier remark when a later page answers it. Code runs every action, refuses to send forms or leave the site, and checks the proof Ember gives.
3. **Looks.** Each of 6 screenshots (3 phone sizes, 3 desktop sizes) is judged by 3 independent Ember calls; code takes the median score and the majority. Ember marks the region of each visible problem and code cuts the evidence photo from that region.
4. **Reads.** The page text, the privacy policy, a second-language edition and the inner pages, like an editor. Code keeps a reported problem only when the quoted words are really on the page.
5. **Reads the whole catalog** of a store: every listing, in parallel batches, to find listings that are not goods for sale, such as payment requests published as products.
6. **Weighs.** Ember picks the few findings that matter most for this business.
7. **Writes.** The owner report in English and Spanish, a ready-to-paste code fix per finding, the drawn evidence cards, and the Spanish version of every other line of the report.
8. **Checks itself.** Two calls fact-check both reports against the measured facts and list any unsupported claim.

## Measured numbers

One audit makes 38 to 171 Ember calls, most of them at the same time, costs 0.04 to 0.19 USD and takes one to two and a half minutes. A scan has no time limit: every step runs until it finishes. That number of model calls per site is only practical at Ember's price and speed.

Measured on December 3, 2026, on a single computer. These are the audits shown in the demo video; the last four ran at the same time, which makes each slower than it would be alone:

| Site | Seconds | Ember calls | Cost (USD) | Grade | Findings | Requirements met | Unsupported claims found by the fact-check |
|---|---|---|---|---|---|---|---|
| The built-in flawed demo site | 71.0 | 98 | 0.0993 | FAILING | 21 | 46 of 67 | 0 |
| An online store with 2,833 listings | 147.8 | 171 | 0.1884 | NEEDS WORK | 34 | 47 of 81 | 0 |
| A business site | 75.2 | 116 | 0.1060 | FAILING | 27 | 42 of 69 | 0 |
| A second business site | 54.5 | 103 | 0.1003 | FAILING | 21 | 49 of 70 | 0 |
| A personal site | 100.3 | 47 | 0.0549 | GOOD | 3 | 69 of 73 | 0 |
| A small business site | 87.7 | 38 | 0.0401 | EXCELLENT | 2 | 72 of 74 | 0 |

## Baseline

The checklist was written using the findings of professional audits published by Metrolux Solutions Inc as baselines, so those audits are not an independent test of it.

## Run it

Requires Python 3.11 or newer.

    pip install -r requirements.txt
    python -m playwright install chromium

Copy .env.example to .env and paste a Meta Model API key as MODEL_API_KEY. Then:

    python app.py

Open http://127.0.0.1:5055 and paste a website address. The key is read only from the environment or .env, and .env is in .gitignore.

## Files

| File | What it does |
|---|---|
| app.py | Local web interface |
| pipeline.py | Runs one audit in two stages: quiet measuring, then the browser work |
| checks_http.py, checks_render.py, checks_browser.py, checks_seo.py, checks_trust.py, tls_check.py, software.py, wordpress.py, sitewide.py, pagespeed.py, botwall.py | Measurement |
| findings.py, findings_extra.py, findings_pro.py, grade.py | Severity, cost, checklist and grade rules |
| site_profile.py | Ember classifies the site |
| explorer.py | Ember explores with memory |
| vision.py | Ember looks |
| content_review.py, reading_extra.py | Ember reads |
| catalog.py | Ember reads the catalog |
| priority.py | Ember weighs |
| report.py | Ember writes the report |
| translate.py | Ember translates the remaining lines into Spanish |
| attribution.py | Marks each finding as found by the tool or by Ember |
| fixes.py | Ember writes code fixes |
| evidence_cards.py | Ember draws evidence |
| verify.py | Ember fact-checks |
| evidence.py | Code photographs each problem |
| ember_client.py | The only place that calls Ember; writes the trace |
| netguard.py, url_guard.py | Refuse local and private addresses on every request |
| shopper.py, crawl.py | Earlier separate versions of the exploring session, kept for reference |
| demo_sites/broken/ | A deliberately flawed test site |

## Trace and proof of Ember usage

Runtime model: muse-ember-1.0 only, through the Meta Model API Responses endpoint (https://api.meta.ai/v1/responses). No other AI model runs in the app for the scope of this hackathon.

- traces/build/ has one JSON file per build call: full prompt, full reply, tokens, seconds, cost.
- traces/runtime/ has one JSON file per runtime call, including every tool call of the exploring session.
- traces/ledger.jsonl has one line per call. The sum of estimated_cost_usd is the total spent.

In some runtime traces of third-party sites the content is withheld and only the token counts are kept.

## How it was built

The project was started about one hour before the submission deadline, for personal reasons that left no other time available, and was finished in the late-submission window: about six hours of work in total, on the night of December 2 to 3, 2026.

With that little time, and after reading the hackathon rules, the build was organised the way software development appears to be heading:

1. **Design.** I wrote the product requirements document, set the direction and made the product and design decisions throughout the build.
2. **Orchestrator as an accelerator.** An AI coding assistant that is not Ember was used only in an orchestrator capacity, writing no code in the repo. It turned the requirements document and the developer's instructions into small, very specific written task specifications, sent them to Muse Ember in parallel, ran what came back, and returned failures to Ember as written change requests. It wrote no source file in this repository; what it sent to Ember was those task specifications, the results of test runs, and Ember's own review findings.
3. **Builder.** The project was built on Ember and its code was written entirely by Ember: every source file, the reviews of those files and every fix. 36 Python files and about 25,700 lines, in 393 build calls costing 2.42 USD.

The result combines the judgment, design and oversight of an experienced developer, the orchestrating ability of a larger model for faster iteration (given the no code in the repo constraint, leaving the full build to the smaller model), and the development speed, low cost and building capabilities of Muse Ember.

Every build prompt and reply is in traces/build/. The whole build and every audit together used about 8.3 USD of the 10 USD credit across about 7,900 Ember calls. Shortly before submission the Meta Model API usage page showed 18M input tokens (28.3% of them served from cache), 13.8M output tokens and 1.78 USD of the credit remaining. The repository's own ledger (traces/ledger.jsonl) totals 8.83 USD, because it does not apply the discount for cached input tokens. By that ledger, 2.42 USD went to the build (1.97 USD writing and fixing code, 0.45 USD on Ember reviewing its own files) and 6.41 USD to running audits during testing and for the demo.

## License

Copyright (C) 2026 Rodrigo Landa.

Released under the GNU Affero General Public License, version 3 (AGPL-3.0). Anyone may use, study and adapt this code, provided that whatever is built from it, including a hosted service, is published under the same license. The full text is in the LICENSE file.

## Current limits

- It is a local tool that answers only on 127.0.0.1.
- Every request and every browser request is checked against local and private addresses, but a name that changes its address between the check and the connection is not caught.
- Cost ranges are rough estimates set in code. They are not quotes.
- Google PageSpeed often refuses requests without a key, so speed is measured in the local browser.
- Design, content and priority judgments are Ember's opinion and can be wrong. That is why quotes are verified, screenshots are judged three times and reports are fact-checked.
- A scan has no time limit, so a large site takes two to three minutes. Each step has a 300-second safety stop, and the exploring session opens at most 8 pages.
- The tool never fills in or sends a form, so it cannot test what a form does.
- Fix code written by Ember should be reviewed before use.
