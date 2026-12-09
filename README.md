# SecuLens for PHP

[English](README.md) | [日本語](README.jp.md)

Independent native PHP security assessment CLI and library. Import SPDX or CycloneDX JSON SBOMs, match dependency versions against OSV advisory snapshots, evaluate SPDX license policies, review PHP syntax trees and generate customer-facing Word and JSON reports. PHP 8.2+; no Python, Node.js or Trivy runtime is needed.

**Version 1.1.0.** Matches are evidence from the supplied snapshot; AST findings are review candidates. Full SAST, exploitability and legal compliance determinations are outside this release. The [Python](https://github.com/masahiroid/seculens-python) and [JS/TypeScript](https://github.com/masahiroid/seculens) implementations share the JSON report schema.

## Installation

Requires PHP 8.2 or later, Composer 2 and PHP extensions `curl`, `dom`, `mbstring`, `xml` and `zip` (plus dependencies' requirements).

Until Packagist registration is complete, install from the repository:

```sh
git clone https://github.com/masahiroid/seculens-php.git
cd seculens-php
composer install --no-dev
php bin/seculens
```

A source archive is also available from [GitHub Releases](https://github.com/masahiroid/seculens-php/releases). Extract it, run `composer install --no-dev` inside it and use `php bin/seculens`. Dependencies are not bundled.

After Packagist registration, the planned Composer command is:

```sh
composer require --dev masahiroid/seculens
vendor/bin/seculens
```

That command requires the package to be registered on Packagist first. A CLI installed through Composer is named `seculens`; the Composer package identifier includes its required vendor prefix. See [publishing instructions](docs/publishing.md).

## Interactive wizard

Run `seculens` with no arguments, or `php bin/seculens` from the source checkout. English is the default; enter `ja` at the language prompt for Japanese. To start directly in Japanese:

```sh
php bin/seculens wizard --lang ja
```

Choose SBOM assessment or generation. Assessment collects the SBOM, local database or explicit OSV download, optional license policy and PHP source, customer/target/preparer, report style, output directory and findings exit policy. Customer layout is the wizard default. Review the settings and confirm before execution. EOF or declining confirmation cancels without starting; Ctrl+C exits 130 on platforms with `pcntl`. Relative paths are based on the current working directory.

## Assess an existing SBOM

Offline assessment using a local OSV snapshot:

```sh
php bin/seculens scan bom.json --db database.json --policy policy.json \
  --source ./src --customer "Customer Company" --target "Customer Web Service" \
  --issuer "Assessment Team" --lang ja --report-style customer --output reports/customer
```

Use the repository's synthetic examples:

```sh
php bin/seculens scan examples/cyclonedx.json --db examples/database.json \
  --policy examples/policy.json --source examples --report-style customer --output reports/demo
```

**Example advisories are fabricated demonstration records, not a production database.** Output contains `report.docx`, `report.json`, the original `sbom.json` and `database.json`. SHA-256 hashes identify the exact SBOM and database text. Reusing a snapshot stabilizes assessment results; timestamps and generated DOCX metadata can differ.

To download candidate advisories explicitly:

```sh
php bin/seculens scan bom.json --fetch-osv --output reports/live
```

`--fetch-osv` sends package names and ecosystems to `api.osv.dev`. Matching is performed locally. Source code, versions and the entire SBOM are not uploaded. The wizard discloses this before execution. Fetching requires network access; HTTP failures or malformed responses stop the assessment. `--db` assessment does not use the network. Choose exactly one of `--db` and `--fetch-osv`.

## Lockfile integrity and cool-off

Every scan reads `package-lock.json` and `composer.lock` from the `--source` directory, or from the SBOM's directory when `--source` is not given. It reports:

- `SC-INSECURE-REGISTRY-URL`: a package resolved or downloaded over plain `http://`.
- `SC-INTEGRITY-MISMATCH`: a `package-lock.json` `integrity` value that matches none of the SBOM hashes for the same name, version and algorithm. Hex SBOM digests are compared in base64, as npm stores them.

A missing or unparseable lockfile is skipped. This check does not use the network.

```sh
php bin/seculens scan sbom.json --db database.json --cool-off 7 --output reports
```

`--cool-off DAYS` (1 to 3650) reports `SC-PACKAGE-AGE-UNVERIFIED` for npm, PyPI and Packagist releases younger than `DAYS` days. It sends package names and versions to `registry.npmjs.org`, `pypi.org` and `repo.packagist.org`. A release date that cannot be fetched is not reported, so a clean result does not prove that every release is old enough. The MCP `seculens_scan` tool accepts the same options as `lockfileDir` and `coolOffDays`.

## Generate SBOMs

Install [Syft](https://github.com/anchore/syft) separately:

```sh
php bin/seculens sbom ./project --format cyclonedx --output bom.cdx.json
php bin/seculens sbom ./project --format spdx --output bom.spdx.json
```

Use `--syft /path/to/syft` to select an executable. SecuLens invokes Syft with separate process arguments and validates the supported output fields. It does not install or execute the scanned project's code. Existing SBOMs from other tools can be imported directly. Syft's inventory can include Composer dependencies; the vulnerability and license assessments are implemented in PHP inside SecuLens.

## Remediation guidance

When the supplied database names a fixed version, a vulnerability finding gains `remediation.upgradeTo`: the lowest `fixed` version above the installed one that none of the finding's merged advisories affect. The recommendation then reads "Upgrade to X or later, …". The target comes only from the database snapshot; validate the upgrade before shipping it. Findings without such a version keep the general recommendation.

## Reviewer notes

Attach reviewer commentary to findings with `--notes`:

```json
{
  "schemaVersion": "1.0",
  "notes": [
    { "ruleId": "GHSA-xxxx-xxxx-xxxx", "subject": "pkg:npm/lodash@4.17.20", "author": "Security team", "text": "Upgrade scheduled for the March release." }
  ]
}
```

- `ruleId` matches a finding's rule ID or any alias; `subject` (optional) limits the note to one subject. Matching notes are added to the finding as `notes` (source, author, text) in file order and shown under the finding in Word reports.
- A note that matches nothing adds a `NOTE-UNMATCHED` review finding. Notes do not change statuses or exit codes, and SecuLens does not verify them.
- `seculens validate notes.json --kind notes` checks a file against `schemas/notes-1.0.schema.json`. MCP `seculens_scan` accepts the same object as `notes`.

## Report templates

A template sets reusable wording and layout for the Word report:

```json
{
  "schemaVersion": "1.0",
  "title": "Quarterly Supplier Security Review",
  "introduction": "This review covers the release candidate delivered on 1 December.",
  "closing": "Contact security@example.com with questions.",
  "issuer": "Example Security",
  "style": "customer",
  "language": "ja",
  "includeComponents": false
}
```

```sh
seculens scan sbom.json --db osv.json --template template.json
```

- Every field except `schemaVersion` is optional. `title` replaces the report title, `introduction` follows the opening summary and `closing` ends the report. `includeComponents: false` leaves out the component table.
- `style`, `language` and `issuer` are defaults: `--report-style`, `--lang` and `--issuer` on the command line take precedence.
- `seculens validate template.json --kind template` checks a file against `schemas/template-1.0.schema.json`. The JSON report is unchanged by templates.

## Supported input and matching

- SPDX 2.2/2.3 JSON package records and dependency relationships.
- CycloneDX 1.4–1.7 JSON components, nested components and dependency relationships.
- Package URLs `pkg:npm`, `pkg:pypi` and `pkg:composer` with versions.
- npm SemVer precedence; PyPI PEP 440 precedence and normalized names.
- Packagist versions follow Composer normalization: leading `v`, one to four numeric parts, build metadata ignored, and stability suffixes ordered dev < alpha (`a`) < beta (`b`) < RC < stable < patch (`pl`, `p`). Branch versions (`dev-main`, `1.x-dev`) remain unassessed.
- OSV explicit versions, `SEMVER`/`ECOSYSTEM` intervals, fixed/last-affected/limit boundaries, withdrawn records, pagination and advisory alias consolidation per component.

Malformed, unsupported or incomplete ranges are recorded as unassessed, rather than treated as a clean result. GIT-only ranges, other ecosystems, SPDX 3 and XML are not supported. Input checks cover fields used by SecuLens, not full standards conformance. Database completeness and vulnerable-code reachability cannot be established from an SBOM. **No match means no matching record in the supplied snapshot, not absence of vulnerabilities.**

## License policy

```json
{
  "allow": ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"],
  "deny": ["AGPL-3.0-only", "AGPL-3.0-or-later"]
}
```

SPDX expressions are parsed with `AND`, `OR`, parentheses and `WITH` exceptions. `AND` requires all branches to be allowed; `OR` accepts an allowed choice. Exceptions require a complete expression entry. Deny takes precedence for the same leaf. Unknown, custom or missing licenses require review. Without a policy, licenses require review. Declared license accuracy, source licensing, distribution obligations and regulatory compliance are not verified.

## Prioritization

Add an optional `context` to the policy file to rank vulnerabilities for one environment. Without it, reports have no priority. Severity and CVSS scores never change.

```json
{
  "allow": ["MIT"],
  "context": {
    "defaults": { "exposure": "internal", "justification": "Runs on the private network" },
    "components": [
      { "name": "lodash", "ecosystem": "npm", "reachability": "not-reachable", "justification": "Only used by build scripts" }
    ]
  }
}
```

Each finding starts from a baseline: Critical is P1, High and Unrated are P2, Medium is P3, Low and None are P4. Each stated factor then moves it one level, within P1 to P4. None stays P4.

| Factor | Raises | No change | Lowers |
|---|---|---|---|
| `exposure` | `internet` | `internal` | `isolated` |
| `reachability` | `reachable` | `unknown` | `not-reachable` |
| `criticality` | `high` | `medium` | `low` |

The first `components` entry that matches the package name (and `ecosystem`, if given) and states a factor wins; otherwise `defaults` applies. Every entry requires a `justification`. Each finding records the factors used, their effect, source and justification in `priority`, and the Word report shows them. SecuLens does not verify these statements, so a priority does not establish exploitability.

## Waivers

A waiver records an approved decision not to act on a finding until a date. Pass a waiver file with `--waivers`:

```json
{
  "schemaVersion": "1.0",
  "waivers": [
    {
      "ruleId": "GHSA-xxxx-xxxx-xxxx",
      "subject": "pkg:npm/example@1.2.3",
      "justification": "The affected function is not used in production builds",
      "approvedBy": "Security team",
      "expires": "2027-03-31"
    }
  ]
}
```

```sh
seculens scan sbom.json --db osv.json --waivers waivers.json --fail-on-findings
```

- `ruleId` matches a finding's rule ID or any of its aliases. `subject` (optional) must equal the finding's subject; without it the waiver covers every subject.
- `justification`, `approvedBy` and `expires` (`YYYY-MM-DD`, inclusive, compared with the report date in UTC) are required. Unknown keys and invalid dates are rejected with exit code 2.
- A waived finding keeps its status and evidence and gains a `waiver` record (source, justification, approver, expiry). It is left out of exit codes only; Word reports show the waiver under the finding.
- A waiver that has expired adds a `WAIVER-EXPIRED` review finding and no longer applies. A waiver that matches nothing adds `WAIVER-UNMATCHED`.
- `seculens validate waivers.json --kind waivers` checks a file against `schemas/waivers-1.0.schema.json`. MCP `seculens_scan` accepts the same object as `waivers`.

## Baseline diffs

Compare two `report.json` files, for example last month's report and today's:

```sh
seculens diff baseline/report.json reports/report.json -o diff.json --fail-on-new
```

- Findings are paired by category, rule ID, subject and file; line numbers, summaries and evidence are ignored. Duplicate keys pair in report order.
- Each entry is `new`, `resolved`, `changed` or `unchanged`. `changes` lists which of `status`, `severity` (level), `priority` (level) and `waiver` differ.
- A current finding without a waiver carries the baseline waiver as `carriedWaiver` while that waiver is still active on the current report's date (UTC). An expired baseline waiver is not carried and the entry is `changed`.
- Without `-o` the diff JSON is printed. `--fail-on-new` exits `1` when a new finding is an affected vulnerability, a denied license or a security candidate without a waiver. Invalid reports exit `2`.
- The output follows `schemas/diff-1.1.schema.json` (`seculens validate diff.json --kind diff`). MCP `seculens_diff` takes `baselinePath` and `currentPath`.

## PHP AST review

`--source` parses `.php` files using [nikic/PHP-Parser](https://github.com/nikic/PHP-Parser), without importing or executing them. Rules flag:

- `eval`, shell execution functions and backticks.
- `unserialize`, nonliteral include/require paths, `md5`/`sha1` uses needing security-context review.
- Concatenated or interpolated arguments to `query`/`exec` method calls; receiver types are not resolved.
- Functions above cyclomatic complexity 10 or control nesting depth 4. Boolean operators, coalescing, cases, match arms and ternaries contribute to complexity. Nested functions are measured separately.

Imports of functions are recognized syntactically. Namespace fallback, shadowing, variable calls, data flow and receiver types are not fully resolved. Rules can miss unsafe code or produce candidates requiring manual review. Hash uses are not automatically insecure in nonsecurity contexts. Syntax errors and an explicitly requested source tree with no PHP files are coverage findings. Vendor, dependency/build directories and symlinks are skipped.

## Word report modes

`--report-style customer` produces a dedicated cover, executive summary, severity colors, numbered findings register/details, component coverage table, evidence hashes and footer page numbers. Direct scans default to `standard`; the wizard defaults to `customer`.

`--customer`, `--target` and `--issuer` fill customer, target and preparer. Target defaults to the SBOM filename. `--lang en` is the default; `--lang ja` translates principal headings, overview, built-in review summaries and recommendations. Advisory content and technical evidence retain their original language.

Critical/High are red, Medium amber, Low blue, None green and Unrated gray. Labels supplement colors. Severity derives from validated CVSS 3.0/3.1 base vectors, CVSS 4.0 vectors or recognized OSV database labels. Applicable `affected.severity` overrides top-level vectors. Alias consolidation retains provenance and displays the highest supported severity. CVSS 2 and malformed vectors are preserved but not scored; absent other usable evidence they remain Unrated. Severity is not inferred from prose, code candidates or licenses; CVSS 0/None does not mean absence of vulnerabilities.

Japanese DOCX embeds Noto Sans JP (SIL OFL 1.1), adding approximately 4 MB. Report layout was checked using LibreOffice rendering; final pagination may vary with the Word viewer. Original metadata, field paths and references remain in report JSON schema `1.1`, compatible with the other implementations. PHP `sourceAnalysis` also records discovered/parsed file counts.

## Schema validation

```sh
seculens validate sbom.json                 # SPDX 2.2/2.3 or CycloneDX 1.4–1.7 JSON
seculens validate report.json --kind report # SecuLens report schema 1.1–1.4
seculens validate waivers.json --kind waivers # SecuLens waiver file 1.0
seculens validate diff.json --kind diff       # SecuLens report diff 1.0–1.1
seculens validate notes.json --kind notes   # SecuLens reviewer notes 1.0
seculens validate template.json --kind template # SecuLens report template 1.0
```

Validation runs offline against the official schemas bundled in `schemas/` (see its README for sources, hashes and licenses). Output is JSON `{valid, schema, errors[]}`. Exit code `0` means valid; `2` means invalid, an unsupported version, or an input error. Schema validation checks structure and formats only; it does not prove an SBOM is complete or that findings are correct.

## Exit codes

- `0`: assessment completed without incomplete coverage; findings may still exist.
- `1`: `--fail-on-findings` and a vulnerability, denied license or security candidate exists.
- `2`: invalid input, operational failure or incomplete coverage. When enabled, findings status 1 takes precedence over incomplete coverage.
- Findings with an active waiver do not count toward exit codes `1` or `2`.
- `130`: Ctrl+C interruption on platforms supporting `pcntl`.

## Library API

```php
use SecuLens\Assessment;
use SecuLens\Database;
use SecuLens\Json;
use SecuLens\WordReport;

$records = Database::validate(Json::decode(file_get_contents('database.json')));
$report = Assessment::scan(file_get_contents('bom.json'), $records, [
    'customer' => 'Customer Company',
    'target' => 'Web Service',
    'policy' => ['allow' => ['MIT', 'Apache-2.0']],
]);
WordReport::write($report, 'report.docx', 'ja', 'customer', 'Assessment Team');
```

Use `SecuLens\Analysis::scan($source)` for PHP review; it returns `findings` and `metadata`. `SecuLens\Runner::scan($options)` orchestrates complete CLI-style assessment and output.

## Development

```sh
composer install
composer validate --strict
composer lint
composer test
composer audit
```

See [architecture](docs/architecture.md) and [security policy](SECURITY.md). Apache-2.0 code; bundled font is SIL OFL 1.1. [NOTICE](NOTICE) lists third-party assets. Advisory records retain their source licensing. SecuLens is independent of Trivy and the optical lens company using the SECULENS name.
