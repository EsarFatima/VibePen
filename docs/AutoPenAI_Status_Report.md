# AutoPenAI — Project Status Report

**Purpose of this document:** if you're a teammate picking this up, or pasting this into Claude to continue work, this tells you exactly what exists, what works, what's broken, and where to pick up. Read this before touching any code.

---

## 1. Project Overview (for context)

AutoPenAI is an FYP building an automated security scanner focused on vulnerabilities common in AI-generated ("vibe coded") web applications. The core (current focus) is a **detector**: code that finds security problems either by reading source code (static analysis) or by attacking a running app with real requests (dynamic testing). Findings get scored by severity/confidence and ranked. Later phases (not started) add an LLM report generator, a React dashboard, and broader tool integration (Nmap, SQLMap).

The team is divided into: **Person 1** (static analyzer), **Person 2A** (dynamic — access control/CORS/auth), **Person 2B** (dynamic — injection/XSS), **Person 3** (scoring + dataset).

---

## 2. Environment / Setup Status

✅ **Fully working and documented.**

- Repo cloned, Python 3.11 venv set up in `backend/`
- `requirements.txt` committed and working
- Docker running two sandbox targets:
  - `dvwa` container → `http://localhost:8080`
  - `juice-shop` container → `http://localhost:3000`
- **Known gotcha, already solved:** DVWA needs a one-time manual step after first container start — visit `http://localhost:8080/setup.php` and click "Create/Reset Database," or login will silently fail and bounce to setup.php. This is documented in `docs/AutoPenAI_Team_Onboarding.md`.
- DVWA credentials are local-only and must be configured through an ignored `.env` file or environment variables. Do not copy real credentials into project documentation.
- Reference docs already in repo:
  - `docs/AutoPenAI_Team_Onboarding.md` — full setup instructions for new machines
  - `docs/evaluation_notes.md` — DVWA security-level test results (see section 5 below)

---

## 3. Person 2A — Access Control Checks

✅ **Done, working, committed.**

**Files (`backend/detector/dynamic/`):**
- `auth_session.py` — logs into DVWA, handles CSRF token, verifies session, also has `set_dvwa_security()` / `get_dvwa_security_level()` (see note below — these were added mid-session and are shared with 2B)
- `cors_checks.py` — checks for wildcard CORS headers
- `auth_bypass_checks.py` — checks if protected pages are reachable without login
- `rate_limit_checks.py` — checks if rapid requests ever get throttled
- `run_dynamic_access.py` — combines all of the above

**Verified result:** running `python -m detector.dynamic.run_dynamic_access` against DVWA correctly returns a `missing_rate_limit` finding (DVWA has no rate limiting, confirmed real). CORS and auth-bypass checks return empty against the specific tested paths — this is correct behavior, not a bug (those specific paths are properly protected in DVWA).

**Status: this module's Definition of Done is met. No known open issues.**

---

## 4. Person 2B — Injection & XSS Checks

✅ **Done, working, tested at all DVWA security levels.**

**Files (`backend/detector/dynamic/`):**
- `injection_checks.py` — `check_sql_injection_error_based()`, `check_sql_injection_boolean()` — **working**
- `xss_checks.py` — `check_reflected_xss()` **working**; `check_stored_xss()` **fixed** ✅
- `error_handling_checks.py` — `check_verbose_error_handling()` — **working** (NEW)
- `run_dynamic_injection.py` — combines all checks, takes a `security_level` parameter

### What's working
- ✅ SQLi error-based detection — detects leaked SQL errors at Low security
- ✅ SQLi boolean-based detection — detects response length differences at Low security
- ✅ Reflected XSS detection — detects unescaped input reflection at Low-High security
- ✅ Stored XSS detection — detects stored payloads persisting at Low-Medium security (fixed by making CSRF token optional)
- ✅ Verbose error handling detection — detects PHP/SQL error leaks and technical details across all security levels
- ✅ Full 4-level DVWA security sweep completed and documented in `docs/evaluation_notes.md`

### What changed this session
- **Fixed**: `check_stored_xss()` now handles forms without CSRF tokens
- **Added**: `check_verbose_error_handling()` to detect information disclosure via error messages
- **Result**: All findings tested and verified at Low/Medium/High/Impossible security levels

**Status: Person 2B's Definition of Done is MET. All checks working. No known open issues.**

---

## 5. Evaluation Data Collected This Session

Full writeup in `docs/evaluation_notes.md`. Summary table:

| Security Level | SQLi (error-based) | SQLi (boolean-based) | Reflected XSS |
|---|---|---|---|
| Low | ✅ Detected | ✅ Detected | ✅ Detected |
| Medium | ❌ Not detected | ❌ Not detected | ✅ Detected |
| High | ❌ Not detected | ❌ Not detected | ✅ Detected |
| Impossible | ❌ Not detected | ❌ Not detected | ❌ Not detected |

**Why this matters:** this shows the detector correctly tracks DVWA's actual mitigation strength — SQLi gets blocked once `mysqli_real_escape_string()` is introduced (Medium+), while reflected XSS stays exploitable until Impossible's proper `htmlspecialchars()` escaping. This is real, citable evaluation evidence, not just a smoke test. Known limitation already documented: our SQLi payloads are quote-based only; other payload types (numeric-context injection, time-based blind) haven't been tested and might behave differently.

---

## 6. Person 1 — Static Analyzer

❌ **Status unknown from this session — was assigned to a peer via `AutoPenAI_Peer_Task_Assignments.md`.**

Per the task doc, Person 1 should be building, in `backend/detector/static/`:
- `secret_rules.py` — hardcoded secrets detection
- `injection_rules.py` — unsafe eval + SQL string concatenation detection
- `xss_rules.py` — unsafe innerHTML detection
- `run_static.py` — combines all checks, meant to be tested against real cloned Juice Shop source code

**Action needed:** check in with whoever owns this — confirm progress against the Definition of Done in the task doc (all 4 files exist, `run_static.py` runs without errors, has been tested against real Juice Shop source).

---

## 7. Person 3 — Scoring + Dataset

❌ **Status unknown from this session — was assigned to a peer via `AutoPenAI_Peer_Task_Assignments.md`. Not built by the project owner in this session.**

Per the task doc, Person 3 should be building, in `backend/detector/scoring/` and `dataset/`:
- `weights.py` — severity/confidence lookup tables
- `scorer.py` — `score_finding()`, `score_all()`, `rank_findings()`
- `dataset/metadata.json` — dataset entry structure

**Action needed:** check in on progress. Note: this module can now be tested against REAL findings instead of fake sample data, since Person 2A and 2B both have genuine working output — recommend pointing `score_all()` at the actual output of `run_dynamic_access()` and `run_dynamic_injection()` combined, once Person 3 has `scorer.py` built.

---

## 8. Immediate Next Steps (in priority order)

1. ✅ **Fix `check_stored_xss`** — COMPLETE. Made CSRF token optional on form submissions.
2. ✅ **Build verbose error handling checks** — COMPLETE. Added `error_handling_checks.py` to detect information disclosure.
3. **Check in with Person 1 and Person 3** — confirm their status and build skeleton code for both.
4. **Once Person 1 and Person 3 have working code**, schedule the joint integration session to build `run_full_scan.py` combining static + dynamic + scoring — this needs all three/four people present together, not done solo, since schema mismatches surface here.
5. **Extend SQLi payload coverage** (noted as a limitation in evaluation_notes.md) — worth doing before final evaluation write-up, not urgent right now.
6. **Repeat the security-level sweep methodology against Juice Shop** where applicable, for a second data point beyond DVWA.

---

## 9. Known Gotchas To Remember (so nobody re-debugs these)

- DVWA needs `setup.php` → "Create/Reset Database" run once after a fresh container start, or login silently fails.
- DVWA's security level is **not** purely session-based — it appears to persist more globally than expected; but our code explicitly calls `set_dvwa_security()` every run anyway, so this is a non-issue in practice as long as that function is used.
- Always run detector scripts as modules from the `backend/` folder: `python -m detector.dynamic.xxx`, never `python detector\dynamic\xxx.py` directly, or imports break.
- If `ImportError: cannot import name X from Y` shows up, the file exists but is empty/wasn't saved after pasting — this has happened multiple times this session, always check the file isn't blank first.
- DVWA credentials are machine-specific; use the local ignored `.env` file or environment variables and never record real values in documentation.

---

## 10. Current Status Update — September 2026

> This section is the current status and supersedes older unfinished items above where they conflict.

### Overall position

The project is now a working dynamic-scanning prototype with automatic target detection, shared scoring, scan history, and a simple dashboard. The user enters only a website URL; the system decides which checks to run.

### Supported targets

| Target | Automatic detection | Dashboard scan | Current coverage |
|---|---:|---:|---|
| OWASP Juice Shop | ✅ | ✅ | Application-specific API checks plus browser safety checks |
| DVWA | ✅ | ✅ | Public access checks plus authenticated SQLi, XSS, rate-limit, and error checks |
| Unknown live website | ✅ | ✅ | Safe generic HTTPS and security-header checks |

### Juice Shop verified result

Live target: `http://localhost:3000`

- Anonymous scan: 3 findings, risk score `15.5`
- Authenticated scan with two test accounts: 6 findings, risk score `28.2`
- 2 critical, 1 medium, 3 low in the authenticated scan
- Anonymous administrative configuration access
- Cross-account access to another user's basket
- Wildcard CORS
- Missing browser safety headers
- Detailed error pages on unauthenticated order-history and user-data requests

Relevant files:

- `backend/detector/dynamic/juice_shop_checks.py`
- `backend/detector/dynamic/run_dynamic_juice_shop.py`
- `backend/target_detection.py`

### DVWA verified result

Live target: `http://localhost:8080`

- 14 findings
- Risk score: `36.5`
- Authentication verified through the local server environment
- Finding categories include missing rate limiting, SQL injection, XSS, and verbose error handling

Relevant file:

- `backend/detector/dynamic/run_dynamic_dvwa.py`

The dashboard does not display or return passwords. Authenticated DVWA checks require server-side environment variables:

```powershell
$env:DVWA_USERNAME = "admin"
$env:DVWA_PASSWORD = "<local password>"
$env:DVWA_SECURITY_LEVEL = "low"
```

The current running DVWA container accepted the standard local `admin` / `password` credentials during verification. Teammates must use the credentials configured by their own DVWA instance.

### Generic live-site checks

Unknown reachable websites receive a baseline scan instead of an empty or misleading clean result:

- HTTPS usage
- Content Security Policy
- Referrer Policy
- Permissions Policy

Example verified target: `https://example.com` returned one low-severity missing-header finding.

The report explains that only general checks were performed because the application was not recognized.

### Scoring and reporting

Implemented in `backend/detector/scoring/scorer.py`:

- Deterministic finding IDs
- Severity and confidence
- Per-finding score
- Risk score total
- Severity counts
- Ranking by score
- Plain-language descriptions and remediation guidance

### Dashboard and history

Implemented in `backend/app.py`:

- URL-only user workflow
- Automatic target detection
- Risk score and severity summary
- Finding evidence and remediation
- Animated gear while a scan is running
- Clear completed and failed states
- Simple language for non-technical users
- Recent scan timeline
- Target-specific scan history
- `POST /api/scan`
- `GET /api/history`

Authenticated scan history is stored in the database and scoped to each account. Existing records in `backend/scan_history.json` are not imported because they have no reliable owner mapping. The current page is a functional prototype; it is intentionally simple and can later be replaced by the Figma-designed UI without changing the scan API.

### Team ownership of current work

- **Member 1 — Static analysis:** source-code checks for hardcoded secrets, unsafe SQL construction, `eval()`, unsafe HTML rendering, and insecure dependencies.
- **Member 2A — Dynamic access and authentication:** DVWA and Juice Shop access-control, authentication, CORS, rate-limit, and cross-account work.
- **Member 2B — Dynamic injection and behavior:** SQL injection, XSS, error disclosure, input reflection, and browser safety checks.
- **Member 3 — Scoring and reporting:** severity, confidence, risk ranking, history, and the shared report contract.
- **Network Reconnaissance & Host Discovery:** URL to IP tracking and automated port scanning via Nmap 7.991 and fallback socket scanning.

### Network Reconnaissance & Nmap Integration — September 2026

- **Module**: `backend/scanners/network_scanner.py`
- **Capabilities**:
  - Automatically parses URLs with or without scheme and port (`http://localhost:3000`, `scanme.nmap.org`).
  - Resolves domain names to IPv4 addresses via `socket.gethostbyname`.
  - Discovers open ports and services using `nmap.exe` (installed at `C:\Program Files (x86)\Nmap\nmap.exe`, Nmap 7.991).
  - Uses XML output parsing (`-oX -`) for fast, deterministic extraction of open ports and services.
  - Automatically includes URL-specific ports (e.g. 3000 for Juice Shop, 8080 for DVWA) alongside common web, database, and admin ports.
  - Resilient design: falls back to native Python socket scanning if Nmap times out or is uninstalled on another machine.
- **API & UI Integration**:
  - `/api/scan` returns `network_info` containing hostname, IP address, scanner name, and open ports list.
  - Interactive dashboard (`http://localhost:8000`) renders host & IP badges and an open ports grid in real time.
- **Verified Results**:
  - `http://localhost:3000` $\rightarrow$ IP `127.0.0.1`, detected open ports: 80, 3000, 3306, 8080 (0.7s - 1.5s scan time).
  - `https://example.com` $\rightarrow$ IP `172.66.147.243`, detected open ports: 80, 443, 8080, 8443.

### Next steps

1. Build Member 1's static analyzer and test it against cloned Juice Shop source.
2. Normalize static findings to the same format as dynamic findings.
3. Combine static and dynamic results into one full-scan report.
4. Add history comparisons for new, fixed, and unchanged findings.
5. Expand Juice Shop and DVWA endpoint coverage with regression tests. Juice Shop's anonymous and authenticated runner paths now have regression coverage.
6. Replace the prototype dashboard with the final Figma UI while keeping the existing API contract.

---

## 11. Current Status Update — October 2026

This section supersedes older unfinished-status notes above where they conflict.

### Repository layout

- The shared repository is now standalone at `D:\VibePen`.
- The old outer `Design a Page` copy and nested workspace wrapper were removed.
- The single shared React/Vite frontend lives in `frontend/`.
- The FastAPI and scanner implementation lives in `backend/`.
- Git history and the `origin/main` remote are preserved.

### Integrated frontend features

The frontend in `frontend/src/App.tsx` now consumes the teammate backend work through one dashboard:

- Dynamic findings, risk scores, severity counts, and scan history.
- Host and port discovery from the `/api/scan` `network_info` response.
- Source ZIP upload through `/api/scan/upload`.
- Semgrep finding normalization, including uppercase static-analysis severities.
- Clear handling when the backend is unavailable or when an API URL is entered instead of a target URL.

The Vite development server proxies `/api` requests to `http://localhost:8000`.

### Static scanning

- Semgrep `1.179.0` is pinned in `backend/requirements.txt`.
- `python -m detector.static_analyzer` runs successfully.
- A clean result returns an empty findings list rather than a scanner runtime error.
- Uploaded ZIP archives are restricted to `.zip` files and are checked for unsafe archive paths before extraction.

### Verification completed

- Frontend tests: `6 passed`.
- Frontend production build: passed.
- Backend syntax checks: passed.
- `POST /api/scan?target=http://localhost:3000`: passed with findings and network data.
- `GET /api/history`: passed.
- Frontend `/api` proxy: HTTP 200.
- Network scanner: passed using the Python socket fallback.
- ZIP upload endpoint: returned a successful source-scan report.

### Standard local run commands

Backend:

```powershell
cd D:\VibePen\backend
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app:app --host 0.0.0.0 --port 8000
```

Frontend:

```powershell
cd D:\VibePen\frontend
npm install
npm run dev -- --host 0.0.0.0
```

Open `http://localhost:8443/` and enter a target such as `http://localhost:3000`. Do not enter the backend API URL in the target field.


---

## 12. Update — November 2026: Static scan and site crawler

### Added
- **ZIP upload scan** (`POST /api/scan/upload`): every path in the archive is checked before extracting, 100 MB limit, Semgrep scan, results scored with the shared scorer.
- **Semgrep rules** (`backend/detector/rules.yaml`): OpenAI keys, generic API keys, hardcoded passwords, secrets in public env variables (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`), and open database rules (`allow read, write: if true`).
- **npm package existence check** (`backend/detector/package_checker.py`): flags dependencies that do not exist on npm (AI-invented names, "slopsquatting"). Runs on ZIP uploads.
- **Playwright crawler** (`backend/scanners/playwright_crawler.py`): opens the site in a real browser and records inspected pages, same-origin links, forms, scripts and background requests. It is bounded to 10 pages, enforces same-origin navigation, blocks WebSockets, and does not submit forms.
- **JavaScript secret scan** (`backend/scanners/web_scan.py`): checks bounded script downloads for leaked keys using `secret_scanner.py` patterns. Page, script, byte and request limits or runtime errors are reported as incomplete coverage rather than a clean scan.
- **Passive HTTP posture checks**: URL scans record HTTPS use, selected security headers and recognizable authentication/session cookie attributes. Missing headers are hardening observations, not proof of exploitability; cookie values are not included in reports.

### Tested
- Sample vibe-coded ZIP with 5 known flaws: all 5 found, safe lines not flagged.
- Test site with a fake Stripe key in its JavaScript: found, with the key partly hidden in the report.
- Juice Shop crawl: 10 pages, 4 forms, 8 JavaScript files, 0 false secret alerts.
- The crawler originally followed a Juice Shop link to GitHub. Fixed: navigation to other websites is now blocked.

### Known limits
- The crawler visits at most 10 pages and does not log in.
- The browser crawl observes forms but never submits them. Supplied credentials enable only the existing profile-specific DVWA/Juice Shop checks; there is no general authenticated crawler.
- SQL injection and reflected-XSS checks are narrow, target-profile-specific probes, not comprehensive DAST. Stored XSS is skipped because it can persist data.
- Rate limiting is probed only for DVWA with a conservative request count. Broad authorization/access-control coverage, TLS certificate configuration, and general input-validation checks are not part of the current URL scan.
- Browser/API observations describe only requests seen on inspected pages; they are not a complete inventory of an application's endpoints.
- The package check covers npm only.
- Secret detection is pattern-based, so unusual key formats can be missed.

### Current dynamic-analysis status
- **Implemented:** passive HTTP posture checks, bounded same-origin Playwright observation, script-secret pattern scanning, and the existing profile-specific Juice Shop/DVWA checks. Results use the shared check-status model; scanner and per-page failures are visible as incomplete/error coverage.
- **Skipped for safety:** Stored XSS writes and any form submission. The DVWA runner no longer changes the target's configured security level.
- **Not implemented / unsupported:** general-purpose authenticated crawling, broad TLS assessment, and comprehensive input-validation or rate-limit testing. A check that was not run must not be interpreted as passed.

### Setup note
The crawler needs `pip install playwright` and `python -m playwright install chromium`. If Playwright or Chromium is unavailable, the browser check is reported as an error/incomplete check rather than a clean result.

### Next steps
1. Automated tests for the Semgrep rules.
2. Benchmark with known flaws, then precision, recall and false-positive rate.
3. More Semgrep rules (`eval`, `innerHTML`, SQL built from user input).
4. Show ZIP upload results in the dashboard.


## 13. Update — November 24, 2026: First real-code test (OWASP NodeGoat)

### What was tested
The static scanner was run on OWASP NodeGoat, a deliberately vulnerable Node.js app, uploaded as a ZIP through `/api/scan/upload`.

### Result before changes
- 3 findings, risk score 10.8.
- 2 were real (hardcoded `zapApiKey` in config files).
- 1 was a false positive: the password rule matched `$password` in a tutorial page.
- Missed known flaws such as `eval()` on user input and `$where` NoSQL injection.

### Changes made
- `detect-hardcoded-password`: now ignores values that start with `$`, `<`, `{` or `%` (template placeholders).
- New rule `vibepen-eval-usage`: finds `eval()` with something inside the brackets, so comments are skipped.
- New rule `vibepen-nosql-where`: finds `$where`, scanned in JavaScript/TypeScript files only, so tutorial HTML pages are skipped.
- Added matching entries for both rules in `scorer.py`.

### Result after changes
- 7 findings, risk score 30.8, all confirmed real by checking the code:
  - 2 × `$where` in `allocations-dao.js`
  - 3 × `eval(req.body...)` in `contributions.js`
  - 2 × hardcoded `zapApiKey` in `development.js` and `test.js`
- No false positives on this project.

### Limits
- This is one project, so it is a first check and not yet a full benchmark.
- NodeGoat has other flaws the scanner does not detect yet (for example XSS and hardcoded session secrets). Recall will be measured properly with a benchmark script.

### Next
- Test 2–3 more real projects.
- Build a benchmark script (precision, recall, false positive rate).
- Scope Guard: block private addresses and re-check redirects.

## 14. Update — November 24, 2026: Second real-code test (OWASP Juice Shop)

### What was tested
OWASP Juice Shop (deliberately vulnerable app), uploaded as a ZIP.

### First result
- 60 findings. Only about 21 were real.
- About 35 were fake test passwords in `*.spec.ts` files, 4 were example-fix snippets in `codefixes\`, 1 was documentation. Some findings also appeared twice.

### Change made
- The scanner now skips test files, `test`/`tests` folders, `codefixes`, markdown files and `node_modules`.

### Result after the change
- 21 findings, all real: 3 × `$where`, 2 × `eval`, 16 hardcoded passwords (demo accounts).
- No duplicates and no false positives on this project.

### Limits
- Juice Shop has many more flaws the scanner does not detect yet (e.g. XSS and hardcoded signing keys). This still needs the benchmark script to measure recall.

## 15. Update — November 24, 2026: Benchmark script and first precision/recall results

### What was built
- `backend/benchmark/run_benchmark.py`: scans a project folder and compares the findings with a list of real flaws (`backend/benchmark/expected.json`). A flaw counts as found when the same file and the same rule are reported.
- The list of real flaws was made by searching the code directly (not from scanner output), so the scanner is not marking its own homework.

### Results (static scanner, hardcoded-secret, eval and NoSQL-injection categories)
| Project | Reported | Real flaws listed | Found | Precision | Recall |
|---|---|---|---|---|---|
| OWASP NodeGoat | 5 | 5 | 5 | 1.00 | 1.00 |
| OWASP Juice Shop | 7 | 9 | 7 | 1.00 | 0.78 |

### Notes
- NodeGoat reached recall 1.0 only after we added the `vibepen-hardcoded-session-secret` rule, which the first benchmark run showed was missing (recall was 0.80). So the NodeGoat result is partly tuned to NodeGoat. Juice Shop is the fairer test.
- Juice Shop misses: a hardcoded signing key written inside `createHmac(...)` in `lib/insecurity.ts`, and an SQL query built from user input in `routes/login.ts` (no SQL rule yet).
- The real-flaw lists only cover the categories the current rules aim at. Other flaws in these apps (e.g. XSS) are not in the lists, so these numbers are not overall recall.

### Next
- Add a rule for SQL built from user input and extend the secret rule to keys written inside function calls.
- Re-run the benchmark and record the change.


## 16. Update — November 24, 2026: Static testing finished, handoff

### Final benchmark results
| Project | Reported | Real flaws listed | Found | Precision | Recall |
|---|---|---|---|---|---|
| OWASP NodeGoat | 5 | 5 | 5 | 1.00 | 1.00 |
| OWASP Juice Shop | 10 | 10 | 10 | 1.00 | 1.00 |

### Rules added during testing
`vibepen-eval-usage`, `vibepen-nosql-where`, `vibepen-hardcoded-session-secret`, `vibepen-sql-string-query`. The password rule was tightened and the scanner now skips test, docs and example-fix files.

### How to read these numbers
- They cover only the flaw types our rules target. Other flaws in these apps (e.g. XSS) are not in the lists, so this is not overall recall.
- The rules were tuned while looking at these two apps, so the scores are optimistic. A fair next test is a project the rules were not written for.
- On the first Juice Shop run, one finding looked like a false positive but was a real flaw missing from our list (`routes/search.ts`). Real-flaw lists should be checked by a second person.

### How to re-run
`python benchmark/run_benchmark.py` from the `backend` folder. Target folders are set in `backend/benchmark/expected.json`.

### Remaining follow-up
- Hash domain-verification challenge tokens at rest; the current implementation stores the token so it can be displayed to the domain owner.
- Test ownership verification against a page we control.
- Benchmark against additional projects the rules were not tuned on.

The outbound scope checks, account-isolated history routes, and ZIP report display listed in earlier versions of this section have since been implemented.

## 17. Current security behavior and limitations

This section describes the current implementation and supersedes older TODOs above when they conflict.

### Scan completion and errors

- URL scan reports include `scan_status` (`complete`, `partial`, or `failed`), per-check outcomes, and safe scanner-error messages. A missing or failed check is not rendered as a passed check.
- ZIP reports include dependency-check outcomes: registry failures and invalid manifests are errors, while the package cap and non-registry sources are reported as skipped coverage. These outcomes affect `scan_status` instead of appearing clean.
- The dashboard shows only backend-provided checks and coverage counts. It explicitly says that the reported checks are not comprehensive security coverage.
- Starting a new URL or ZIP scan clears the displayed prior report. A failed request shows an alert instead of making an old or empty report look like the new result.
- ZIP scans return the existing report schema plus file-analysis summary and dependency check data. The UI distinguishes files analyzed from files not scanned.

### Request and target protections

- Cookie-backed scan, domain-management, history-delete, and logout requests require an exact allowed Origin or Referer; the frontend and target URL are validated separately.
- Outbound HTTP uses `SafeSession`: it rejects private/non-global DNS answers, pins validated addresses, disables environment proxies, requires TLS verification, and restricts redirects to the original origin. The local sandbox exception is opt-in and limited to explicitly named localhost hosts and ports.
- Outbound requests have bounded timeouts and non-streamed response bodies. Explicit streaming callers must enforce their own read bound; the domain-verification page reader does so.
- Browser crawling is same-origin constrained but is not an operating-system network sandbox. Only scan systems and domains you are authorized to test.

### Static and dynamic coverage limits

- ZIP static analysis scans supported text/configuration files selected by the analyzer. Binary files and excluded files are not treated as source text; the report's file counts are not a guarantee that every archive entry was analyzed.
- Git metadata/history is not scanned. Secrets present only in old Git commits are therefore outside current ZIP-scan coverage.
- Dynamic checks are profile-specific and intentionally limited. Missing credentials, unsupported checks, and opt-in checks are reported as skipped; a clean result from these checks does not prove that the target is secure.
- Stored XSS is opt-in because it may persist test data on the target. Review and clean the authorized lab target after opting in.
- The automated tests cover scanner orchestration, response limits, exact-origin authorization, and cleanup. No live Docker target was exercised for this status update.