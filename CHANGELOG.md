# Changelog

## 1.10.0

- Add dataflow AST rules: user input (for example request parameters, command-line arguments or superglobals) assigned to local variables is followed in source order to dangerous calls within the same function or the file's top level. New rule IDs `PHP-TAINT-CODE`, `-COMMAND`, `-SQL`, `-HTML`, `-PATH` and `-DESERIALIZATION` are security review candidates whose evidence names the source and sink lines. Reassignment and known sanitizers clear the taint; parameters are not sources and nested functions are separate scopes. Existing rules are unchanged.
- A shared fixture (`dataflow.json`) holds the dataflow cases and expected findings for all three implementations; each checks the cases for its own language.
- The report schema is unchanged (1.4).

## 1.9.2

- Fix: `--cool-off` no longer passes silently when a release date cannot be retrieved. The report adds a coverage limitation (translated in the Japanese Word report) whenever any npm, PyPI or Packagist component could not be checked. MCP `seculens_scan` does the same and now returns the report's `limitations`.
- Add `Integrity::assessPackageCoolOff`, `Integrity::coolOffUnverified` and `Integrity::COOL_OFF_LIMITATION`; `checkPackageCoolOff` is unchanged. The shared `supply-chain.json` fixture gains `expectedUnverified`.
- Dependencies: nikic/php-parser 5.10.0, opis/json-schema 2.6.3, symfony/console and symfony/process 7.4.24, phpunit 11.5.58. No known vulnerabilities in runtime or development dependencies.

## 1.9.1

- Docs: README and README.jp open with what SecuLens produces (Word and JSON reports from SPDX and CycloneDX SBOMs), a sample report preview, a quick start from the bundled sample SBOM and links to the other implementations, the Zenn walkthrough and the TIP product page. Package description and keywords mention SPDX, CycloneDX, SBOM, OSV and Word reports. Installation now starts from Packagist (`composer require --dev masahiroid/seculens`) instead of describing registration as pending.

## 1.9.0

- Add remediation guidance: a vulnerability finding gains `remediation.upgradeTo`, the lowest fixed version in the supplied database that none of its merged advisories affect, and a recommendation naming it.
- Add reviewer notes: `--notes <file>` (`schemas/notes-1.0.schema.json`) attaches author and text to matching findings as `notes`; a note that matches nothing adds `NOTE-UNMATCHED`. MCP `seculens_scan` accepts `notes`.
- Add report templates: `--template <file>` (`schemas/template-1.0.schema.json`) sets the Word report title, introduction, closing, issuer, style, language and whether to include the component table. Command-line options take precedence.
- Report schema 1.4 adds `remediation` and `notes` to findings; diff schema 1.1 accepts them. Older reports and diffs still validate. `seculens validate` adds `--kind notes` and `--kind template`.
- Shared fixtures (`remediation.json`, `notes.json`, `template.json`) check the results in all three implementations.

## 1.8.0

- Add `seculens diff <baseline> <current>`: compares the findings of two reports and labels each one `new`, `resolved`, `changed` or `unchanged`, listing which of status, severity, priority and waiver changed. Findings are paired by category, rule ID, subject and file.
- A baseline waiver that is still active on the current report's date is carried to the matching current finding as `carriedWaiver`.
- `--fail-on-new` exits 1 for new affected vulnerabilities, denied licenses or security candidates; `-o` writes the diff to a file.
- Add `schemas/diff-1.0.schema.json` and `seculens validate --kind diff`. MCP adds the `seculens_diff` tool.
- A shared fixture (`diff.json`) checks diff results field for field in all three implementations.

## 1.7.0

- Add waivers: `--waivers <file>` reads an approved, expiring list of findings to accept (`schemas/waivers-1.0.schema.json`). A waiver matches a rule ID or alias, optionally limited to one subject, and requires a justification, an approver and an expiry date.
- A waived finding keeps its status and evidence and gains a `waiver` record; it is excluded only from exit codes. Word reports show the waiver under the finding.
- Expired waivers no longer apply and add a `WAIVER-EXPIRED` review finding; waivers that match nothing add `WAIVER-UNMATCHED`.
- Report schema 1.3 adds `waiver` to findings. `seculens validate --kind report` still accepts schema 1.1 and 1.2 reports, and `--kind waivers` validates waiver files.
- MCP `seculens_scan` accepts `waivers` and reports a `waived` count; its vulnerability and license counts exclude waived findings.
- A shared fixture (`waivers.json`) checks waiver results field for field in all three implementations.
- Update `opis/json-schema` to 2.6.2.

## 1.6.0

- PHP parity: every scan now runs the lockfile integrity check (`package-lock.json` and `composer.lock` next to the SBOM, or in `--source`), and `scan` gains `--cool-off DAYS`. Findings no longer carry a placeholder `line` of 1.
- Lockfile checks now agree across TypeScript, Python and PHP. A shared fixture (`supply-chain.json`) checks every finding field in all three. Odd-length hex digests are no longer decoded, mismatch evidence lists SBOM hashes as compact JSON, and the composer.lock recommendation text is the same in every implementation.
- `--cool-off` now checks npm, PyPI and Packagist releases in every implementation, not only the implementation's own ecosystem. It accepts 1 to 3650 days and rejects anything else with exit code 2. Release dates come from `registry.npmjs.org`, `pypi.org` and `repo.packagist.org`; lookups time out after 10 seconds and failed lookups are not reported.
- MCP `seculens_scan` accepts `lockfileDir` and `coolOffDays`, matching the TypeScript and Python servers.
- Document the lockfile integrity and cool-off checks in the README.

## 1.5.1

- Word report generation no longer prints PHP 8.5 "Using null as an array offset" deprecations from `phpoffice/phpword`. Only deprecations raised inside that library while the report is being written are hidden; all other errors are still reported.
- No change to findings or report output.

## 1.5.0

- Calculate CVSS 4.0 scores from `CVSS_V4` vectors using FIRST's published tables. Advisories with only a CVSS 4 vector are no longer Unrated.
- Add optional customer-context prioritization (P1 to P4) through `context` in the policy file. Severity is unchanged, and each finding records the factors, effects, sources and justifications behind its priority.
- Report schema 1.2 adds `priority` to findings. `seculens validate --kind report` still accepts schema 1.1 reports.
- Word reports list higher priorities first and show the priority evidence.

## 1.4.0

- Packagist matching now follows Composer version normalization: one to four numeric parts (e.g. `5.4.0.1`), build metadata ignored, and stability order dev < alpha < beta < RC < stable < patch (`a`, `b`, `pl`, `p` aliases and `-dev` suffixes included).
- Branch versions such as `dev-main` and `1.x-dev` remain unassessed, and other unrecognized Composer syntax is reported as unknown instead of guessed.
- Add a shared Composer version test corpus (`composer-versions.json`) used identically by the TypeScript, Python and PHP implementations.

## 1.3.0

- Align the release version with SecuLens for Python 1.3.0 (which now requires Python 3.11+). No functional changes.

## 1.2.0

- Add `seculens validate` for offline JSON Schema validation of SPDX 2.2/2.3 and CycloneDX 1.4–1.7 SBOMs and SecuLens reports (`--kind report`).
- Bundle the official upstream SPDX and CycloneDX schemas with source hashes and licenses, plus the cross-language report schema `report-1.1.schema.json`.
- Export `validateDocument` / `validate_document` / `Validation::validate` from the library API.

## 1.1.0

- Add lifecycle script detection (`SC-LIFECYCLE-SCRIPT`) in `composer.json`, `package.json` and `package-lock.json`.
- Add supply-chain AST inspection rules for shell execution (`PHP-SHELL`), environment variable access (`PHP-PROCESS-ENV`), and sensitive path references (`PHP-SENSITIVE-PATH`).
- Add Model Context Protocol (MCP) stdio server (`seculens mcp`) supporting Claude Desktop, Cursor, and other AI agents.
- Add lockfile integrity verification (`SC-INTEGRITY-MISMATCH`, `SC-INSECURE-REGISTRY-URL`).
- Add transitive dependency depth calculation in SBOM parsing.
- Add weekly Dependabot automated updates and pull request dependency review workflow.

## 1.0.0

- Align the Python, JavaScript/TypeScript and PHP release versions at 1.0.0.
- Includes SPDX/CycloneDX assessment, native vulnerability matching, license policies, language-native AST review, bilingual wizard and customer Word reports.
- Includes output file safety fixes from the preceding maintenance release.

## 0.1.2

- Protect report and SBOM output from destination symlink overwrite, and restrict new report file permissions.
- Reject URL/stream wrapper paths in local JSON input and output.


## 0.1.1

Exclude development dependencies and test caches from Composer archives; interrupt blocked wizard input immediately on Ctrl+C.

## 0.1.0

Initial independent PHP implementation with SPDX/CycloneDX JSON import, local OSV version matching for npm/PyPI/Packagist, SPDX license-expression policies, PHP AST review and complexity, bilingual CLI wizard, customer/standard Word reports, embedded Japanese font, shared JSON schema 1.1, SHA-256 evidence snapshots and Syft SBOM generation.
