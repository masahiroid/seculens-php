<?php
declare(strict_types=1);
namespace SecuLens\Tests;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SecuLens\Analysis;
use SecuLens\Json;

final class DataflowTest extends TestCase
{
    private string $directory;
    protected function setUp(): void { $this->directory = sys_get_temp_dir().'/seculens-df-'.bin2hex(random_bytes(6)); mkdir($this->directory); }
    protected function tearDown(): void { foreach (glob($this->directory.'/*') ?: [] as $file) { unlink($file); } rmdir($this->directory); }

    public static function cases(): array
    {
        $fixture = json_decode(Json::read(__DIR__.'/fixtures/dataflow.json'), true, 128, JSON_THROW_ON_ERROR);
        $cases = [];
        foreach ($fixture['cases'] as $case) { if ($case['language'] === 'php') { $cases[$case['name']] = [$case]; } }
        return $cases;
    }

    private function taint(string $file, string $code): array
    {
        file_put_contents($this->directory.'/'.$file, $code);
        $flows = array_values(array_filter(Analysis::scan($this->directory)['findings'], static fn(array $f): bool => str_starts_with($f['ruleId'], 'PHP-TAINT-')));
        foreach ($flows as $f) { self::assertSame('security', $f['category']); self::assertSame('review', $f['status']); }
        usort($flows, static fn(array $a, array $b): int => $a['line'] <=> $b['line']);
        return array_map(static fn(array $f): array => ['rule'=>substr($f['ruleId'], 4), 'line'=>$f['line'], 'evidence'=>$f['evidence']], $flows);
    }

    #[DataProvider('cases')]
    public function testSharedDataflowCases(array $case): void
    {
        self::assertSame($case['expected'], $this->taint($case['file'], $case['code']));
    }

    public function testNoFlowWithoutSourceThroughSanitizerOrAcrossFunctions(): void
    {
        $code = "<?php\nfunction a(\$v) { system(\$v); }\nfunction b() { \$v = \$_GET['v']; return fn() => system(\$v); }\nfunction c() { system(escapeshellarg(\$_GET['v'])); }\nfunction d(\$pdo) { \$pdo->query('SELECT ' . \$pdo->quote(\$_POST['q'])); }\n\\Other\\system(\$_GET['x']);\n";
        self::assertSame([], $this->taint('safe.php', $code));
    }

    public function testCompoundAssignmentAndListTargets(): void
    {
        $code = "<?php\nfunction f() {\n    [\$a, \$b] = [\$_REQUEST['a'], 'x'];\n    \$c = 'ls ';\n    \$c .= \$a;\n    passthru(\$c);\n}\n";
        self::assertSame([['rule'=>'TAINT-COMMAND','line'=>6,'evidence'=>'source $_REQUEST (line 3) -> sink passthru (line 6)']], $this->taint('concat.php', $code));
    }
}
