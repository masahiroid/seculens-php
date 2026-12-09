<?php
declare(strict_types=1);
namespace SecuLens;

/** Report templates: customer wording and layout choices for the Word report. */
final class Template
{
    private const TEXT = ['title','introduction','closing','issuer'];

    /** Validates a decoded template (decode with objects so {} and [] stay distinct) and returns it as an associative array. */
    public static function validate(mixed $input): array
    {
        if (!($input instanceof \stdClass || (is_array($input) && $input !== [] && !array_is_list($input)))) { throw new \InvalidArgumentException('Template must be an object'); }
        $t = $input instanceof \stdClass ? get_object_vars($input) : $input;
        foreach (array_keys($t) as $key) {
            if (!in_array($key, ['schemaVersion',...self::TEXT,'style','language','includeComponents'], true)) { throw new \InvalidArgumentException("Template has unknown key $key"); }
        }
        if (($t['schemaVersion'] ?? null) !== '1.0') { throw new \InvalidArgumentException('Template schemaVersion must be 1.0'); }
        foreach (self::TEXT as $key) {
            if (array_key_exists($key, $t) && (!is_string($t[$key]) || trim($t[$key]) === '')) { throw new \InvalidArgumentException("Template $key must be a non-empty string"); }
        }
        if (array_key_exists('style', $t) && !in_array($t['style'], ['standard','customer'], true)) { throw new \InvalidArgumentException('Template style must be standard or customer'); }
        if (array_key_exists('language', $t) && !in_array($t['language'], ['en','ja'], true)) { throw new \InvalidArgumentException('Template language must be en or ja'); }
        if (array_key_exists('includeComponents', $t) && !is_bool($t['includeComponents'])) { throw new \InvalidArgumentException('Template includeComponents must be a boolean'); }
        return json_decode(json_encode($input, JSON_THROW_ON_ERROR), true, 128, JSON_THROW_ON_ERROR);
    }
}
