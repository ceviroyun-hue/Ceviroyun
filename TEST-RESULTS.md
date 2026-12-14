# Test results / Test sonuçları

## Public distribution smoke check — 1.4.0-beta.2

The [published package CI run](https://github.com/ceviroyun-hue/Ceviroyun/actions/runs/49222134786) passed on PHP 8.3. It installed the exact public version directly from Packagist into a fresh temporary Composer project (no custom repository, plugins or scripts), verified the reported version and a successful clean scan, then ran the published GitHub Action pinned to the beta.2 commit. This is a maintainer-run integration test, not independent adoption, live cPanel validation or a full security audit.

## 1.4.0-beta.2 — Report priority regression

The priority-retention fix merged in [PR #4](https://github.com/ceviroyun-hue/Ceviroyun/pull/4). The [PR run](https://github.com/ceviroyun-hue/Ceviroyun/actions/runs/49221380369) and [main run](https://github.com/ceviroyun-hue/Ceviroyun/actions/runs/49221457282) both completed successfully on PHP 8.1–8.5. The 2,002-file synthetic regression verifies the capped 2,000-detail list, the full counters, and retention of the late high-severity indicator. These runs cover the fix prior to the beta.2 version bump; consult the release's own CI run for its final commit. No live cPanel or external adoption testing is claimed.

## Version 1.3.0 — local regression results

| Runtime | Scanner | Advisory fixtures | Configuration/history/monitor |
|---|---:|---:|---:|
| PHP 8.1.34 | 57/57 | 16/16 | 25/25 |
| PHP 8.2.36 | 57/57 | 16/16 | 25/25 |
| PHP 8.3.37 | 57/57 | 16/16 | 25/25 |
| PHP 8.4.28 | 57/57 | 16/16 | 25/25 |
| PHP 8.5.13 | 57/57 | 16/16 | 25/25 |

490/490 local scanner, advisory and operational checks; 20/20 PHP 8.1 controller simulation checks (510 total). The simulation invokes actual CLI monitor against a temporary directory and checks that an integrity alert contains no filename. No real host cron, email delivery, live advisory API, production HTTP or external system was tested. Configuration findings report textual indicators, not verified active server settings. See tests/results-v1.3.txt.

## Version 1.2.0 — local regression results

| Runtime | Scanner incl. shell indicators | Advisory fixtures |
|---|---:|---:|
| PHP 8.1.34 | 57/57 | 16/16 |
| PHP 8.2.36 | 57/57 | 16/16 |
| PHP 8.3.37 | 57/57 | 16/16 |
| PHP 8.4.28 | 57/57 | 16/16 |
| PHP 8.5.13 | 57/57 | 16/16 |

365/365 local scanner/advisory fixture checks and 15/15 controller simulation checks on PHP 8.1.34. Shell, log and image detection tests use inert PHP comments, synthetic filenames and harmless image fixtures, not live shell samples. The advisory tests use invented package names and IDs, not real vulnerability claims, and simulate API responses. Real outbound OSV and CISA requests, current feed availability, actual HTTP session transport, cPanel deployment and actual mobile rendering are not verified. See tests/advisories.php and the captured tests/results-v1.2.txt.

The illustrative report in docs/images/tespit-raporu.png was generated from a separate real local PHP 8.1 CLI run: 6 synthetic files, 5 indicators (1 high / 4 medium), 0 read errors. Run `php tests/demo-report.php` to reproduce. It is a diagram, not a browser screenshot.

## Version 1.1.0 — historical local results

PHP-WASM CLI scanner regression checks run on each version below. The existing controller simulation was repeated on PHP 8.1.

| Runtime | Automated checks | Status |
|---|---:|---|
| PHP 8.1.34 | 41/41 | Passed |
| PHP 8.2.36 | 41/41 | Passed |
| PHP 8.3.37 | 41/41 | Passed |
| PHP 8.4.28 | 41/41 | Passed |
| PHP 8.5.13 | 41/41 | Passed |
| PHP 8.1.34 controller | 12/12 | Passed |

New regressions: direct user-input file access checks, unquoted dotenv credentials limited to .env files, case-insensitive PHP tags in image-like files, and redaction of dummy credential values. Native GitHub CI runs separately; [view current CI](https://github.com/ceviroyun-hue/Ceviroyun/actions). Live cPanel/HTTPS and visual browser tests remain unverified.

## Version 1.0.0 — historical results

Tested 13 December 2026. PHP ran through the PHP-WASM CLI runtime installed temporarily for verification; no runtime dependency is included in the release ZIP. The package itself is standard PHP.

| Runtime | Automated checks | Status |
|---|---:|---|
| PHP 8.1.34 | 37/37 | Passed |
| PHP 8.2.36 | 37/37 | Passed |
| PHP 8.3.37 | 37/37 | Passed |
| PHP 8.4.28 | 37/37 | Passed |
| PHP 8.5.13 | 37/37 | Passed |
| PHP 8.1.34 controller (CLI simulation) | 12/12 | Passed |
| PHP 8.1.34 syntax lint | 10/10 files | Passed |
| PHP 8.5.13 syntax lint | 10/10 files | Passed |

The controller simulation ran the actual application with synthetic request variables and real PHP sessions, exercised installer password generation, login, session regeneration, unauthorized actions, CSRF rejection, scans, JSON export, baseline confirmation and persistence, localization, logout. It does not test actual HTTP transport, headers or cookie delivery. Unit tests used synthetic, non-executed fixture source, a temporary site directory and private data. No user site was scanned.

Two early assertions failed because a permission finding was counted as a code finding in the clean-source test, and the line-number assertion incorrectly inspected permission findings that do not have source lines. Those assertions were corrected, and the final runs above passed.

**Not verified:** live cPanel deployment, end-to-end HTTPS/browser/cookie behavior, production load, independent security audit,. A local PHP-WASM web server could not be reached by curl in this environment. The local Chromium executable was unavailable, so mobile/desktop visual browser validation could not be completed; the stylesheet uses responsive breakpoints and the HTML controller output was verified. Do not deploy to production before a staging review.

Reproduce on native PHP:

```sh
php tests/run.php
python3 tests/controller.py
find private public tests -name '*.php' -print0 | xargs -0 -n1 php -l
```

For full console output from these test runs, see `tests/results.txt`. The published 1.0.0 release additionally passed all five native GitHub CI matrix jobs (PHP 8.1–8.5), including scanner and simulated controller checks. [Verified workflow](https://github.com/ceviroyun-hue/Ceviroyun/actions/runs/49143297408).

## Downstream integration — beta preparation

Native GitHub Actions passed the existing regression suites, 14 additional
consumer CLI assertions, strict Composer validation, local Composer dependency
installation and the composite Action smoke test on PHP 8.1, 8.2, 8.3, 8.4
and 8.5 in the [integration PR](https://github.com/ceviroyun-hue/Ceviroyun/actions/runs/49148162860)
and [main merge](https://github.com/ceviroyun-hue/Ceviroyun/actions/runs/49148234117).
The local PHP-WASM wrapper returned success even for explicit nonzero PHP exit
codes; the native CI result is authoritative for those CLI exit-code assertions.
No Packagist install, unrelated downstream repository, or live cPanel was tested.



The independent consumer CLI is exercised by `python3 tests/consumer.py`
against disposable synthetic files; the CI matrix also attempts Composer
path-package installation and a local composite Action smoke test.
Check the linked workflow for actual native results; these additions
are separate from the historical v1.3.0 test counts above.
