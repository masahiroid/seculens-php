<?php
declare(strict_types=1);
namespace SecuLens\Tests;
use PHPUnit\Framework\TestCase;
use SecuLens\{Assessment,Database,Json,Runner,WordReport};
use Symfony\Component\Process\Process;

final class ReportCliTest extends TestCase
{
    private string $directory;
    protected function setUp(): void { $this->directory=sys_get_temp_dir().'/seculens-report-'.bin2hex(random_bytes(6));mkdir($this->directory); }
    protected function tearDown(): void
    {
        $items=new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->directory,\FilesystemIterator::SKIP_DOTS),\RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($items as $file) { $file->isDir()?rmdir($file->getPathname()):unlink($file->getPathname()); }rmdir($this->directory);
    }
    private function options(): array
    {
        $base=dirname(__DIR__).'/examples/';
        return ['sbom'=>$base.'cyclonedx.json','db'=>$base.'database.json','policy'=>$base.'policy.json','source'=>$base,'lang'=>'ja','report-style'=>'customer','output'=>$this->directory,'customer'=>'顧客 & Example <Company>','target'=>'PHP target','issuer'=>'Assessment team'];
    }
    public function testWordGenerationKeepsVendorDeprecationsOffTheCli(): void
    {
        $o=$this->options();
        $process=new Process([PHP_BINARY,'-d','display_errors=stderr','-d','error_reporting=-1',dirname(__DIR__).'/bin/seculens','scan',$o['sbom'],'--db',$o['db'],'--lang','ja','--output',$this->directory]);
        $process->run();
        self::assertSame(0,$process->getExitCode(),$process->getErrorOutput());
        self::assertStringNotContainsString('Deprecated',$process->getOutput().$process->getErrorOutput());
        self::assertFileExists($this->directory.'/report.docx');
    }
    public function testWordGenerationRestoresTheCallersErrorHandler(): void
    {
        $seen=[];set_error_handler(static function(int $no,string $msg) use (&$seen): bool { $seen[]=$msg;return true; });
        try {
            $report=Runner::scan(['sbom'=>$this->options()['sbom'],'db'=>$this->options()['db'],'output'=>$this->directory])['report'];
            WordReport::write($report,$this->directory.'/again.docx');
            try { WordReport::write($report,$this->directory.'/bad.docx','fr'); self::fail('Invalid language accepted'); } catch (\InvalidArgumentException) {}
            trigger_error('caller deprecation',E_USER_DEPRECATED);
        } finally { restore_error_handler(); }
        self::assertSame(['caller deprecation'],$seen);
    }
    public function testScanChecksLockfilesAndCoolOff(): void
    {
        $o=$this->options();
        file_put_contents($this->directory.'/composer.lock',json_encode(['packages'=>[['name'=>'acme/http','dist'=>['url'=>'http://mirror.example/a.zip']]]],JSON_UNESCAPED_SLASHES));
        $component=Runner::scan(['sbom'=>$o['sbom'],'db'=>$o['db'],'output'=>$this->directory.'/probe'])['report']['sbom']['components'][0];
        $dates=[$component['ecosystem']=>[$component['name'].'@'.$component['version']=>gmdate('Y-m-d\TH:i:s\Z',time()-86400)]];
        $result=Runner::scan(['sbom'=>$o['sbom'],'db'=>$o['db'],'source'=>$this->directory,'output'=>$this->directory.'/out','cool-off'=>'7','release-dates'=>static fn(): array=>$dates]);
        $rules=array_column($result['report']['findings'],'ruleId','subject');
        self::assertSame('SC-INSECURE-REGISTRY-URL',$rules['acme/http'] ?? null);
        self::assertSame('SC-PACKAGE-AGE-UNVERIFIED',$rules[$component['name'].'@'.$component['version']] ?? null);
        self::assertContains(\SecuLens\Integrity::COOL_OFF_LIMITATION,$result['report']['limitations']);
        $offline=Runner::scan(['sbom'=>$o['sbom'],'db'=>$o['db'],'output'=>$this->directory.'/offline','cool-off'=>'7','release-dates'=>static fn(): array=>[]]);
        self::assertContains(\SecuLens\Integrity::COOL_OFF_LIMITATION,$offline['report']['limitations']);
        self::assertNotContains('SC-PACKAGE-AGE-UNVERIFIED',array_column($offline['report']['findings'],'ruleId'));
        $all=[];
        foreach ($offline['report']['sbom']['components'] as $c) { $all[$c['ecosystem']][$c['name'].'@'.$c['version']]=gmdate('Y-m-d\TH:i:s\Z',time()-86400*30); }
        $verified=Runner::scan(['sbom'=>$o['sbom'],'db'=>$o['db'],'output'=>$this->directory.'/verified','cool-off'=>'7','release-dates'=>static fn(): array=>$all]);
        self::assertNotContains(\SecuLens\Integrity::COOL_OFF_LIMITATION,$verified['report']['limitations']);
    }
    public function testCliRejectsInvalidCoolOffBeforeWritingReports(): void
    {
        $o=$this->options();
        foreach (['0','abc','3651'] as $value) {
            $process=new Process([PHP_BINARY,dirname(__DIR__).'/bin/seculens','scan',$o['sbom'],'--db',$o['db'],'--cool-off',$value,'--output',$this->directory]);
            $process->run();
            self::assertSame(2,$process->getExitCode());
            self::assertStringContainsString('Cool-off must be a whole number',$process->getOutput().$process->getErrorOutput());
        }
        self::assertFileDoesNotExist($this->directory.'/report.json');
    }
    public function testCustomerReportFontAndJsonEvidence(): void
    {
        $options=$this->options();$result=Runner::scan($options);
        self::assertSame(0,$result['exitCode']);
        foreach(['report.docx','report.json','sbom.json','database.json'] as $name) { self::assertFileExists($this->directory.'/'.$name); }
        self::assertSame(hash_file('sha256',$options['sbom']),$result['report']['sbomSha256']);
        self::assertSame(hash_file('sha256',$options['db']),$result['report']['database']['sha256']);
        self::assertSame('PHP',$result['report']['sourceAnalysis']['language']);
        $zip=new \ZipArchive();self::assertTrue($zip->open($this->directory.'/report.docx'));
        $document=$zip->getFromName('word/document.xml');$xml=new \DOMDocument();self::assertTrue($xml->loadXML($document,LIBXML_NONET));
        self::assertStringContainsString('ソフトウェアセキュリティ評価報告書',$document);self::assertStringContainsString('顧客 &amp; Example &lt;Company&gt;',$document);self::assertStringContainsString('F-001',$document);self::assertStringContainsString('tblHeader',$document);self::assertStringContainsString('FEE2E2',$document);
        $table=new \DOMDocument();$table->loadXML($zip->getFromName('word/fontTable.xml'));
        $xp=new \DOMXPath($table);$xp->registerNamespace('w','http://schemas.openxmlformats.org/wordprocessingml/2006/main');
        $entry=$xp->query('//w:embedRegular')->item(0);self::assertNotNull($entry);
        $guid=$entry->getAttributeNS('http://schemas.openxmlformats.org/wordprocessingml/2006/main','fontKey');
        $key=strrev(hex2bin(str_replace(['{','}','-'],'',$guid)));$font=$zip->getFromName('word/fonts/NotoSansJP.odttf');
        for($i=0;$i<32;$i++){$font[$i]=chr(ord($font[$i])^ord($key[$i%16]));}
        self::assertSame(hash_file('sha256',dirname(__DIR__).'/assets/NotoSansJP-Regular.otf'),hash('sha256',$font));$zip->close();
    }
    public function testEnglishStandardReportAndSourceOmitted(): void
    {
        $o=$this->options();$o['lang']='en';$o['report-style']='standard';$o['source']=null;
        $result=Runner::scan($o);self::assertArrayNotHasKey('sourceAnalysis',$result['report']);
        $zip=new \ZipArchive();$zip->open($this->directory.'/report.docx');
        self::assertStringContainsString('Software Security Assessment Report',$zip->getFromName('word/document.xml'));self::assertFalse($zip->getFromName('word/fonts/NotoSansJP.odttf'));$zip->close();
    }
    public function testSyntaxCoverageAndExitCodePrecedence(): void
    {
        file_put_contents($this->directory.'/broken.php','<?php function {');$o=$this->options();$o['source']=$this->directory.'/broken.php';
        self::assertSame(2,Runner::scan($o)['exitCode']);$o['fail-on-findings']=true;self::assertSame(1,Runner::scan($o)['exitCode']);
    }
    public function testConflictingDatabaseModesDoNotCreateOutputs(): void
    {
        $o=$this->options();$o['fetch-osv']=true;
        try { Runner::scan($o);self::fail('Conflicting modes must fail'); } catch(\InvalidArgumentException $e) { self::assertStringContainsString('exactly one',$e->getMessage()); }
        self::assertFileDoesNotExist($this->directory.'/report.docx');
    }
    public function testInvalidCliOptionsAndEofAreSafe(): void
    {
        $command=dirname(__DIR__).'/bin/seculens';
        $p=new Process([PHP_BINARY,$command,'scan','missing.json','--unknown']);$p->run();self::assertSame(2,$p->getExitCode());
        $p=new Process([PHP_BINARY,$command,'wizard','--lang','ja']);$p->setInput('');$p->run();self::assertSame(0,$p->getExitCode());self::assertStringContainsString('中止しました',$p->getOutput());
    }
    public function testCtrlCInterruptsBlockedWizardInput(): void
    {
        if (!function_exists('pcntl_async_signals')) { self::markTestSkipped('pcntl is unavailable'); }
        $input = new \Symfony\Component\Process\InputStream();
        $process = new Process([PHP_BINARY, dirname(__DIR__).'/bin/seculens', 'wizard', '--lang', 'en']);
        $process->setInput($input); $process->setTimeout(3); $process->start();
        try {
            usleep(200000); $process->signal(SIGINT); $process->wait();
            self::assertSame(130, $process->getExitCode());
            self::assertStringContainsString('Cancelled', $process->getErrorOutput());
        } finally { $process->stop(0); $input->close(); }
    }
    public function testGeneratorArgumentsArePassedWithoutShellEvaluation(): void
    {
        $fake=$this->directory.'/fake-syft';
        $fixture=Json::read(dirname(__DIR__).'/examples/cyclonedx.json');
        file_put_contents($fake,"#!".PHP_BINARY."\n<?php\nfile_put_contents(__DIR__.'/args.json',json_encode(\$argv));\necho ".var_export($fixture,true).";\n");chmod($fake,0755);
        $target=$this->directory.'/project $(touch executed)';mkdir($target);
        \SecuLens\Generator::generate($target,'cyclonedx',$this->directory.'/bom.json',$fake);
        $args=Json::decode(Json::read($this->directory.'/args.json'));self::assertSame('dir:'.realpath($target),$args[1]);self::assertSame(['-o','cyclonedx-json'],array_slice($args,2));self::assertFileDoesNotExist($this->directory.'/executed');self::assertSame('CycloneDX',\SecuLens\Sbom::parse(Json::decode(Json::read($this->directory.'/bom.json')))['format']);
    }
}
