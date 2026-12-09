<?php
declare(strict_types=1);
namespace SecuLens\Tests;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SecuLens\{Diff,Json,Mcp,Runner,Validation};
use Symfony\Component\Process\Process;

final class DiffTest extends TestCase
{
    private string $directory;
    protected function setUp(): void { $this->directory = sys_get_temp_dir().'/seculens-diff-'.bin2hex(random_bytes(6)); mkdir($this->directory); }
    protected function tearDown(): void
    {
        $items = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->directory, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($items as $file) { $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname()); }
        rmdir($this->directory);
    }
    public static function cases(): array
    {
        $cases = [];
        foreach (Json::decode(Json::read(__DIR__.'/fixtures/diff.json'))['cases'] as $case) { $cases[$case['name']] = [$case]; }
        return $cases;
    }
    #[DataProvider('cases')]
    public function testSharedDiffCases(array $case): void
    {
        self::assertEquals($case['expected'], Diff::findings($case['baseline'], $case['current'], $case['date']));
    }
    public function testInvalidDate(): void
    {
        $this->expectExceptionMessage('Diff date');
        Diff::findings([], [], '2026-02-30');
    }
    private static function objects(array $value): object { return json_decode(json_encode($value, JSON_THROW_ON_ERROR), false, 128, JSON_THROW_ON_ERROR); }
    /** @return array{string,string,array} */
    private function reports(): array
    {
        $root = dirname(__DIR__);
        Runner::scan(['sbom'=>$root.'/examples/cyclonedx.json','db'=>$root.'/examples/database.json','output'=>$this->directory.'/out']);
        $current = $this->directory.'/out/report.json';
        $report = Json::decode(Json::read($current));
        self::assertNotEmpty($report['findings']);
        $baseline = $this->directory.'/baseline.json';
        file_put_contents($baseline, json_encode(['findings'=>[]] + $report, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        return [$baseline, $current, $report];
    }
    public function testReportDiffValidatesAgainstSchema(): void
    {
        [, , $report] = $this->reports();
        $diff = Diff::reports(['findings'=>[]] + $report, $report, '9.9.9');
        self::assertSame('9.9.9', $diff['tool']['version']);
        self::assertSame(count($report['findings']), $diff['summary']['new']);
        self::assertSame('1.1', $diff['schemaVersion']);
        self::assertTrue(Validation::validate(self::objects($diff), 'diff')['valid']);
        self::assertSame('diff-1.0.schema.json', Validation::validate(self::objects(['schemaVersion'=>'1.0'] + $diff), 'diff')['schema']);
        self::assertFalse(Validation::validate(self::objects(['summary'=>['new'=>1]] + $diff), 'diff')['valid']);
        $broken = $diff; unset($broken['entries'][0]['current']);
        self::assertFalse(Validation::validate(self::objects($broken), 'diff')['valid']);
    }
    public function testCliDiff(): void
    {
        [$baseline, $current] = $this->reports();
        $bin = [PHP_BINARY, dirname(__DIR__).'/bin/seculens', 'diff'];
        $output = $this->directory.'/diff.json';
        $process = new Process([...$bin, $baseline, $current, '-o', $output]); $process->run();
        self::assertSame(0, $process->getExitCode(), $process->getErrorOutput());
        self::assertStringContainsString('new; 0 resolved', $process->getOutput());
        self::assertTrue(Validation::validate(json_decode(Json::read($output), false), 'diff')['valid']);
        $process = new Process([...$bin, $baseline, $current, '--fail-on-new']); $process->run();
        self::assertSame(1, $process->getExitCode());
        self::assertGreaterThan(0, Json::decode($process->getOutput())['summary']['new']);
        $process = new Process([...$bin, $current, $current, '--fail-on-new']); $process->run();
        self::assertSame(0, $process->getExitCode());
        self::assertSame(0, Json::decode($process->getOutput())['summary']['new']);
        file_put_contents($this->directory.'/bad.json', '{"schemaVersion":"1.3"}');
        $process = new Process([...$bin, $this->directory.'/bad.json', $current]); $process->run();
        self::assertSame(2, $process->getExitCode());
        self::assertStringContainsString('not a valid SecuLens report', $process->getOutput().$process->getErrorOutput());
    }
    public function testMcpDiff(): void
    {
        [$baseline, $current, $report] = $this->reports();
        self::assertContains('seculens_diff', array_column(Mcp::TOOLS, 'name'));
        $call = static fn(array $arguments): array => Mcp::handleRequest(['jsonrpc'=>'2.0','id'=>1,'method'=>'tools/call','params'=>['name'=>'seculens_diff','arguments'=>$arguments]])['result'];
        $body = Json::decode($call(['baselinePath'=>$baseline, 'currentPath'=>$current])['content'][0]['text']);
        self::assertSame(count($report['findings']), $body['summary']['new']);
        self::assertTrue($call(['baselinePath'=>dirname(__DIR__).'/composer.json', 'currentPath'=>$current])['isError']);
    }
}
