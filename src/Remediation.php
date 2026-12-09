<?php
declare(strict_types=1);
namespace SecuLens;

/** Remediation: the lowest upgrade that leaves no merged advisory affecting the component. */
final class Remediation
{
    /**
     * Returns the lowest `fixed` version above the component version that every record reports
     * as not affected, or null when the supplied records name no such version.
     */
    public static function upgradeTarget(array $component, array $records): ?string
    {
        $version = $component['version'] ?? null; $ecosystem = $component['ecosystem'] ?? null;
        if (!is_string($version) || $version === '' || !is_string($ecosystem) || $ecosystem === '') { return null; }
        $candidates = [];
        foreach ($records as $r) {
            foreach ($r['affected'] ?? [] as $a) {
                if (!Matcher::samePackage($component, $a['package'])) { continue; }
                foreach ($a['ranges'] ?? [] as $range) {
                    if (!in_array($range['type'], ['SEMVER','ECOSYSTEM'], true)) { continue; }
                    foreach ($range['events'] as $e) {
                        $fixed = $e['fixed'] ?? null;
                        if (is_string($fixed) && (Versions::compare($fixed, $version, $ecosystem) ?? 0) > 0) { $candidates[] = $fixed; }
                    }
                }
            }
        }
        usort($candidates, static fn(string $a, string $b): int => (Versions::compare($a, $b, $ecosystem) ?? 0) ?: strcmp($a, $b) <=> 0);
        foreach ($candidates as $candidate) {
            $upgraded = ['version'=>$candidate] + $component;
            $clear = true;
            foreach ($records as $r) { if (Matcher::match($upgraded, $r) !== 'not-affected') { $clear = false; break; } }
            if ($clear) { return $candidate; }
        }
        return null;
    }
}
