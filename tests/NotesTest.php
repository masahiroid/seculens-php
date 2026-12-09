<?php
declare(strict_types=1);
namespace SecuLens\Tests;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SecuLens\{Json,Mcp,Notes,Remediation,Runner,Template,Validation};
use Symfony\Component\Process\Process;

final class NotesTest extends TestCase
{
    private static function fixture(string $name, bool $objects = false): mixed
    {
        return json_decode(Json::read(__DIR__.'/fixtures/'.$name), !$objects, 128, JSON_THROW_ON_ERROR);
    }
    private static function named(string $file): array
    {
        $cases = [];
        foreach (self::fixture($file)['cases'] as $case) { $cases[$case['name']] = [$case]; }
        return $cases;
    }
    public static function remediationCases(): array { return self::named('remediation.json'); }
    public static function notesCases(): array { return self::named('notes.json'); }
    #[DataProvider('remediationCases')]
    public function testSharedRemediationCases(array $case): void
    {
        self::assertSame($case['expected'], Remediation::upgradeTarget($case['component'], $case['records']));
    }
    public function testComponentWithoutVersionHasNoTarget(): void
    {
        $case = self::fixture('remediation.json')['cases'][0];
        unset($case['component']['version']);
        self::assertNull(Remediation::upgradeTarget($case['component'], $case['records']));
    }
    #[DataProvider('notesCases')]
    public function testSharedNotesCases(array $case): void
    {
        self::assertEquals($case['expected'], Notes::apply($case['findings'], $case['notes']));
    }
    public static function kinds(): array
    {
        return ['notes'=>['notes','notes.json',[Notes::class,'validate'],'Notes'],'template'=>['template','template.json',[Template::class,'validate'],'Template']];
    }
    #[DataProvider('kinds')]
    public function testValidFiles(string $kind, string $file, callable $check): void
    {
        foreach (self::fixture($file, true)->valid as $data) {
            self::assertEquals(json_decode(json_encode($data), true), $check($data));
            self::assertTrue(Validation::validate($data, $kind)['valid'], json_encode($data));
        }
    }
    #[DataProvider('kinds')]
    public function testInvalidFiles(string $kind, string $file, callable $check, string $prefix): void
    {
        foreach (self::fixture($file, true)->invalid as $data) {
            try { $check($data); self::fail('Accepted '.json_encode($data)); }
            catch (\InvalidArgumentException $e) { self::assertStringStartsWith($prefix, $e->getMessage()); }
            self::assertFalse(Validation::validate($data, $kind)['valid'], json_encode($data));
        }
    }
    private static function remove(string $directory): void
    {
        $items = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($items as $file) { $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname()); }
        rmdir($directory);
    }
    public function testCliNotesTemplateAndRemediation(): void
    {
        $directory = sys_get_temp_dir().'/seculens-notes-'.bin2hex(random_bytes(6)); mkdir($directory);
        $root = dirname(__DIR__);
        try {
            file_put_contents($directory.'/notes.json', json_encode(['schemaVersion'=>'1.0','notes'=>[
                ['ruleId'=>'SECULENS-DEMO-NPM','author'=>'Alice','text'=>'Fix planned'],
                ['ruleId'=>'NO-SUCH-RULE','author'=>'Bob','text'=>'Stale'],
            ]]));
            file_put_contents($directory.'/template.json', json_encode(['schemaVersion'=>'1.0','title'=>'Quarterly Supplier Review','closing'=>'Contact the security desk with questions.','style'=>'customer','language'=>'ja','includeComponents'=>false]));
            $process = new Process([PHP_BINARY,$root.'/bin/seculens','scan',$root.'/examples/cyclonedx.json','--db',$root.'/examples/database.json','--notes',$directory.'/notes.json','--template',$directory.'/template.json','--lang','en','--output',$directory.'/out']);
            $process->run();
            self::assertStringContainsString('Assessment complete', $process->getOutput(), $process->getErrorOutput());
            $report = json_decode(Json::read($directory.'/out/report.json'), false, 128, JSON_THROW_ON_ERROR);
            self::assertSame('1.4', $report->schemaVersion);
            self::assertTrue(Validation::validate($report, 'report')['valid']);
            $finding = array_values(array_filter($report->findings, static fn($f): bool => $f->ruleId === 'SECULENS-DEMO-NPM'))[0];
            self::assertEquals([(object)['source'=>'notes[0]','author'=>'Alice','text'=>'Fix planned']], $finding->notes);
            self::assertContains('NOTE-UNMATCHED', array_column($report->findings, 'ruleId'));
            self::assertContains(Notes::LIMITATION, $report->limitations);
            self::assertEquals((object)['upgradeTo'=>'4.17.21'], $finding->remediation);
            self::assertStringStartsWith('Upgrade to 4.17.21 or later', $finding->recommendation);
            $zip = new \ZipArchive(); self::assertTrue($zip->open($directory.'/out/report.docx'));
            $xml = $zip->getFromName('word/document.xml'); $zip->close();
            foreach (['Quarterly Supplier Review','Contact the security desk with questions.','Reviewer note Alice: Fix planned','4 Evidence and Limitations'] as $text) { self::assertStringContainsString($text, $xml); }
            self::assertStringNotContainsString('Component Assessment Coverage', $xml);
            $report->schemaVersion = '1.3';
            self::assertFalse(Validation::validate($report, 'report')['valid']);
            file_put_contents($directory.'/template.json', '{"schemaVersion":"1.0","style":"x"}');
            $bad = new Process([PHP_BINARY,$root.'/bin/seculens','scan',$root.'/examples/cyclonedx.json','--db',$root.'/examples/database.json','--template',$directory.'/template.json','--output',$directory.'/bad']);
            $bad->run();
            self::assertSame(2, $bad->getExitCode());
            self::assertStringContainsString('Template style', $bad->getOutput().$bad->getErrorOutput());
        } finally { self::remove($directory); }
    }
    public function testTemplateSuppliesDefaultsAndJapaneseRemediation(): void
    {
        $directory = sys_get_temp_dir().'/seculens-template-'.bin2hex(random_bytes(6)); mkdir($directory);
        $root = dirname(__DIR__);
        try {
            file_put_contents($directory.'/template.json', json_encode(['schemaVersion'=>'1.0','introduction'=>'Intro text','language'=>'ja','style'=>'standard']));
            $result = Runner::scan(['sbom'=>$root.'/examples/cyclonedx.json','db'=>$root.'/examples/database.json','template'=>$directory.'/template.json','output'=>$directory.'/out']);
            self::assertSame('ja', $result['language']);
            $zip = new \ZipArchive(); self::assertTrue($zip->open($directory.'/out/report.docx'));
            $xml = $zip->getFromName('word/document.xml'); $zip->close();
            self::assertStringContainsString('Intro text', $xml);
            self::assertStringContainsString('4.17.21以降へ更新し', $xml);
            self::assertStringContainsString('5 検査の根拠と制約', $xml);
        } finally { self::remove($directory); }
    }
    public function testMcpScanAttachesNotes(): void
    {
        $root = dirname(__DIR__);
        $call = static fn(array $arguments): array => Mcp::handleRequest(['jsonrpc'=>'2.0','id'=>1,'method'=>'tools/call','params'=>['name'=>'seculens_scan','arguments'=>['sbomPath'=>$root.'/examples/cyclonedx.json','dbPath'=>$root.'/examples/database.json']+$arguments]])['result'];
        $body = json_decode($call(['notes'=>['schemaVersion'=>'1.0','notes'=>[['ruleId'=>'SECULENS-DEMO-NPM','author'=>'A','text'=>'T']]]])['content'][0]['text'], true);
        $finding = array_values(array_filter($body['findings'], static fn(array $f): bool => $f['ruleId'] === 'SECULENS-DEMO-NPM'))[0];
        self::assertSame('notes[0]', $finding['notes'][0]['source']);
        self::assertTrue($call(['notes'=>['notes'=>[]]])['isError']);
    }
}
