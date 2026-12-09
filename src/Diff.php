<?php
declare(strict_types=1);
namespace SecuLens;

/** Baseline diffs: compare the findings of two SecuLens reports. */
final class Diff
{
    private static function key(array $f): array { return [$f['category'], $f['ruleId'], $f['subject'], $f['file'] ?? null]; }
    private static function keyFields(array $f): array
    {
        $key = ['category'=>$f['category'], 'ruleId'=>$f['ruleId'], 'subject'=>$f['subject']];
        if (array_key_exists('file', $f)) { $key['file'] = $f['file']; }
        return $key;
    }
    private static function waiverText(?array $w): ?array { return $w === null ? null : [$w['source'], $w['justification'], $w['approvedBy'], $w['expires']]; }

    /**
     * Pairs findings by category, ruleId, subject and file (line numbers are ignored), in order.
     * A current finding without a waiver carries its baseline waiver while that waiver is still
     * active on $date (YYYY-MM-DD). Entries follow the current report, then resolved findings.
     */
    public static function findings(array $baseline, array $current, string $date): array
    {
        if (!Waivers::isCalendarDate($date)) { throw new \InvalidArgumentException('Diff date must be YYYY-MM-DD'); }
        $used = []; $entries = [];
        $summary = ['new'=>0, 'resolved'=>0, 'changed'=>0, 'unchanged'=>0];
        foreach ($current as $finding) {
            $index = null;
            foreach ($baseline as $i => $before) {
                if (!isset($used[$i]) && self::key($before) === self::key($finding)) { $index = $i; break; }
            }
            if ($index === null) {
                $summary['new']++;
                $entries[] = ['change'=>'new', 'key'=>self::keyFields($finding), 'changes'=>[], 'current'=>$finding];
                continue;
            }
            $used[$index] = true;
            $before = $baseline[$index];
            $carried = !isset($finding['waiver']) && isset($before['waiver']) && strcmp($before['waiver']['expires'], $date) >= 0 ? $before['waiver'] : null;
            $changes = [];
            if ($before['status'] !== $finding['status']) { $changes[] = 'status'; }
            foreach (['severity', 'priority'] as $field) {
                if (($before[$field]['level'] ?? null) !== ($finding[$field]['level'] ?? null)) { $changes[] = $field; }
            }
            if (self::waiverText($before['waiver'] ?? null) !== self::waiverText($finding['waiver'] ?? $carried)) { $changes[] = 'waiver'; }
            $change = $changes === [] ? 'unchanged' : 'changed';
            $summary[$change]++;
            $entry = ['change'=>$change, 'key'=>self::keyFields($finding), 'changes'=>$changes, 'baseline'=>$before, 'current'=>$finding];
            if ($carried !== null) { $entry['carriedWaiver'] = $carried; }
            $entries[] = $entry;
        }
        foreach ($baseline as $i => $finding) {
            if (isset($used[$i])) { continue; }
            $summary['resolved']++;
            $entries[] = ['change'=>'resolved', 'key'=>self::keyFields($finding), 'changes'=>[], 'baseline'=>$finding];
        }
        return ['summary'=>$summary, 'entries'=>$entries];
    }
    private static function side(array $r): array
    {
        return ['createdAt'=>$r['createdAt'], 'target'=>$r['target'], 'sbomSha256'=>$r['sbomSha256'], 'toolVersion'=>$r['tool']['version'], 'schemaVersion'=>$r['schemaVersion']];
    }
    /** Diffs two validated reports, evaluating carried waivers on the current report's date (UTC). */
    public static function reports(array $baseline, array $current, string $version = Assessment::VERSION): array
    {
        return ['schemaVersion'=>'1.1', 'tool'=>['name'=>'SecuLens', 'version'=>$version], 'baseline'=>self::side($baseline), 'current'=>self::side($current)]
            + self::findings($baseline['findings'], $current['findings'], substr($current['createdAt'], 0, 10));
    }
    /** Reads a report file, validates it against the report schema and returns it as arrays. */
    public static function readReport(string $path): array
    {
        $data = json_decode(Json::read($path), false, 128, JSON_THROW_ON_ERROR);
        $result = Validation::validate($data, 'report');
        if (!$result['valid']) {
            $errors = implode('; ', array_map(static fn(array $e): string => ($e['path'] === '' ? '/' : $e['path']).' '.$e['message'], $result['errors']));
            throw new \InvalidArgumentException("$path is not a valid SecuLens report: $errors");
        }
        return json_decode(json_encode($data, JSON_THROW_ON_ERROR), true, 128, JSON_THROW_ON_ERROR);
    }
    /** New findings that would fail `scan --fail-on-findings`. */
    public static function failingNew(array $diff): array
    {
        return array_values(array_filter($diff['entries'], static fn(array $e): bool => $e['change'] === 'new' && !isset($e['current']['waiver'])
            && (in_array($e['current']['status'], ['affected', 'denied'], true) || $e['current']['category'] === 'security')));
    }
}
