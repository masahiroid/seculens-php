<?php
declare(strict_types=1);
namespace SecuLens;

/** Reviewer notes: recorded commentary attached to matching findings. */
final class Notes
{
    public const LIMITATION = 'Reviewer notes are supplied commentary that SecuLens does not verify.';
    private const KEYS = ['ruleId','subject','author','text'];

    private static function text(mixed $value): bool { return is_string($value) && trim($value) !== ''; }
    private static function isObject(mixed $value): bool { return $value instanceof \stdClass || (is_array($value) && $value !== [] && !array_is_list($value)); }
    private static function fields(mixed $value): array { return $value instanceof \stdClass ? get_object_vars($value) : $value; }

    /**
     * Validates a decoded notes file and returns it as associative arrays. Decode with objects
     * (json_decode($text, false)) so that {} and [] stay distinct; arrays are also accepted.
     */
    public static function validate(mixed $input): array
    {
        if (!self::isObject($input)) { throw new \InvalidArgumentException('Notes file must be an object'); }
        $data = self::fields($input);
        foreach (array_keys($data) as $key) { if (!in_array($key, ['schemaVersion','notes'], true)) { throw new \InvalidArgumentException("Notes file has unknown key $key"); } }
        if (($data['schemaVersion'] ?? null) !== '1.0') { throw new \InvalidArgumentException('Notes file schemaVersion must be 1.0'); }
        if (!is_array($data['notes'] ?? null) || !array_is_list($data['notes'])) { throw new \InvalidArgumentException('Notes file notes must be an array'); }
        foreach ($data['notes'] as $index => $entry) {
            $path = "notes[$index]";
            if (!self::isObject($entry)) { throw new \InvalidArgumentException("Notes $path must be an object"); }
            $entry = self::fields($entry);
            foreach (array_keys($entry) as $key) { if (!in_array($key, self::KEYS, true)) { throw new \InvalidArgumentException("Notes $path has unknown key $key"); } }
            foreach (['ruleId','author','text'] as $key) { if (!self::text($entry[$key] ?? null)) { throw new \InvalidArgumentException("Notes $path.$key is required"); } }
            if (array_key_exists('subject', $entry) && !self::text($entry['subject'])) { throw new \InvalidArgumentException("Notes $path.subject must be a non-empty string"); }
        }
        return json_decode(json_encode($input, JSON_THROW_ON_ERROR), true, 128, JSON_THROW_ON_ERROR);
    }
    private static function matches(array $n, array $f): bool
    {
        return ($n['ruleId'] === $f['ruleId'] || in_array($n['ruleId'], $f['aliases'] ?? [], true)) && (!array_key_exists('subject', $n) || $n['subject'] === $f['subject']);
    }
    /**
     * Attaches every matching note to each finding, in file order, and appends a review
     * finding for each note that matched nothing.
     */
    public static function apply(array $findings, array $notes): array
    {
        $used = []; $result = [];
        foreach ($findings as $finding) {
            $attached = [];
            foreach ($notes as $i => $n) {
                if (!self::matches($n, $finding)) { continue; }
                $used[$i] = true;
                $attached[] = ['source'=>"notes[$i]",'author'=>$n['author'],'text'=>$n['text']];
            }
            if ($attached) { $finding['notes'] = [...($finding['notes'] ?? []), ...$attached]; }
            $result[] = $finding;
        }
        foreach ($notes as $i => $n) {
            if (isset($used[$i])) { continue; }
            $result[] = ['category'=>'quality','ruleId'=>'NOTE-UNMATCHED','subject'=>"notes[$i]",'status'=>'review','summary'=>'Reviewer note matched no finding','evidence'=>$n['ruleId'].(array_key_exists('subject', $n) ? ' on '.$n['subject'] : '')."; by {$n['author']}",'recommendation'=>'Remove the note, or correct its ruleId or subject.'];
        }
        return $result;
    }
}
