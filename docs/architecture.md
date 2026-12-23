# Architecture

SecuLens for PHP is a separate implementation. It does not invoke the Python or TypeScript implementations or Trivy. PHP libraries supply syntax parsing, SPDX identifiers, console handling and DOCX serialization; SecuLens implements assessment decisions and reporting.

- `Sbom`: supported SPDX/CycloneDX adapters, package identities and dependency warnings.
- `Versions` / `Matcher`: ecosystem precedence and OSV range evaluation, with explicit unknown outcomes.
- `Database`: snapshot validation and opt-in OSV candidate fetching, pagination and deduplication.
- `Licenses`: parsed expression trees and allow/deny/review policy decisions.
- `Severity` / `Cvss4`: validated CVSS 3 base scores, CVSS 4.0 scores, database labels, applicable overrides and provenance.
- `Priority`: customer-context ranking from the policy `context`, without changing severity.
- `Assessment`: schema 1.4 report contract, hashes, component checks and alias consolidation.
- `Validation`: offline JSON Schema validation against bundled SPDX/CycloneDX/report schemas in `schemas/`; never loads schemas named by input.
- `Analysis`: PHP syntax trees and independent function complexity; no analyzed code execution.
- `Dataflow`: intraprocedural taint tracking from user input sources to sinks within a function or the file's top level; checked against the shared `dataflow.json` fixture.
- `WordReport` / `FontEmbedder`: customer/standard reports and bundled Japanese font embedding.
- `Runner`, `Cli`, `Wizard`: file output, console commands and explicit confirmation/EOF handling.
- `Generator`: separately installed Syft, invoked as an argument array.

All original SBOM/database text is retained. Report IDs include their hashes and the assessment time. Unsupported identities, invalid ranges, syntax errors and missing source coverage remain visible; a lack of matches is never presented as proof of safety.

Composer versions follow Composer normalization and stability order (1.4.0); branch versions (`dev-main`, `1.x-dev`) remain unassessed. Branch alias resolution, interprocedural dataflow, framework-aware sources/sinks (1.10.0 tracks flows within a function), source license discovery, and container/OS vulnerability matching are future work.

Validation includes unit/integration tests, native Composer installation, actual Syft generation in both formats and bilingual report rendering. An external development check compared 1,451 version pairs and all 2,592 CVSS 3.1 base metric combinations with the independent Python implementation; shared sample assessment JSON agreed except tool version.

## Supply-chain checks

Lockfile integrity (`package-lock.json`, `composer.lock`) runs on every scan without network access. `--cool-off` looks up release dates for npm, PyPI and Packagist components and evaluates them with a pure function, so the decision is tested offline against the shared `supply-chain.json` fixture, which all three implementations must reproduce field for field. Failed lookups produce no finding; the subjects without a usable date are returned as `unverified`, and any such subject adds a fixed coverage limitation to the report (`expectedUnverified` in the shared fixture).

## Waivers

`--waivers` reads a file that follows `schemas/waivers-1.0.schema.json`. Waivers are applied after every other check, by a pure function evaluated on the report date (UTC), so the shared `waivers.json` fixture tests matching, expiry and the `WAIVER-EXPIRED` and `WAIVER-UNMATCHED` findings offline in all three implementations. A waived finding keeps its status; only exit codes ignore it.

## Baseline diffs

`seculens diff` reads two reports that pass report schema validation and compares their findings with a pure function, so the shared `diff.json` fixture checks pairing, change detection and waiver carry-over offline in all three implementations. Carried waivers are evaluated on the current report's date (UTC); the diff itself has no timestamp, so the same two reports always produce the same output. The output follows `schemas/diff-1.1.schema.json`.

## Remediation, notes and templates

The upgrade target of a vulnerability finding is computed by a pure function of the component and the OSV records merged into the finding: the lowest `fixed` event above the installed version that every record reports as not affected, using the same version comparison as matching. Reviewer notes are applied after waivers by a pure function, like waivers. The shared `remediation.json` and `notes.json` fixtures check both offline in all three implementations; `template.json` checks template validation. Templates affect only the Word report.
