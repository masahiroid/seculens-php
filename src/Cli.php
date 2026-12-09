<?php
declare(strict_types=1);
namespace SecuLens;
use Symfony\Component\Console\Application;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Formatter\OutputFormatter;

final class Cli
{
    public static function application(): Application
    {
        $app=new Application('SecuLens',Assessment::VERSION);
        $scan=new Command('scan'); $scan->setDescription('Assess SPDX/CycloneDX SBOM and write Word/JSON reports');
        $scan->addArgument('sbom',InputArgument::REQUIRED,'SBOM JSON file');
        foreach (['db'=>'Local OSV snapshot JSON','policy'=>'License policy JSON','source'=>'PHP source file/directory','customer'=>'Customer name','target'=>'Target system name','issuer'=>'Report preparer'] as $name=>$help) { $scan->addOption($name,null,InputOption::VALUE_REQUIRED,$help,$name==='customer'?'Customer':null); }
        $scan->addOption('waivers',null,InputOption::VALUE_REQUIRED,'Waiver JSON: waived findings stay in the report but do not set the exit code');
        $scan->addOption('notes',null,InputOption::VALUE_REQUIRED,'Reviewer notes JSON: notes are attached to matching findings');
        $scan->addOption('template',null,InputOption::VALUE_REQUIRED,'Report template JSON: title, introduction, closing and layout defaults for the Word report');
        $scan->addOption('fetch-osv',null,InputOption::VALUE_NONE,'Fetch OSV candidates; sends package names/ecosystems only');
        $scan->addOption('cool-off',null,InputOption::VALUE_REQUIRED,'Flag npm, PyPI and Packagist releases younger than N days (1-3650); sends package names/versions to those registries');
        $scan->addOption('lang',null,InputOption::VALUE_REQUIRED,'Word language: en / ja','en');
        $scan->addOption('report-style',null,InputOption::VALUE_REQUIRED,'Report layout: standard / customer','standard');
        $scan->addOption('output',null,InputOption::VALUE_REQUIRED,'Report output directory','reports');
        $scan->addOption('fail-on-findings',null,InputOption::VALUE_NONE,'Exit 1 on vulnerabilities, denied licenses or security candidates');
        $scan->setCode(static fn(InputInterface $in,OutputInterface $out): int => self::guard($out,static fn(): int => self::runScan(['sbom'=>$in->getArgument('sbom')]+self::explicitLayout($in),$out)));
        $app->add($scan);
        $sbom=new Command('sbom'); $sbom->setDescription('Generate SBOM with separately installed Syft');
        $sbom->addArgument('directory',InputArgument::REQUIRED,'Project directory');
        $sbom->addOption('format',null,InputOption::VALUE_REQUIRED,'cyclonedx / spdx','cyclonedx')->addOption('output',null,InputOption::VALUE_REQUIRED,'Output file','sbom.json')->addOption('syft',null,InputOption::VALUE_REQUIRED,'Syft executable','syft');
        $sbom->setCode(static fn(InputInterface $in,OutputInterface $out): int => self::guard($out,static fn(): int => self::runGeneration(['directory'=>$in->getArgument('directory')]+$in->getOptions(),$out)));
        $app->add($sbom);
        $validation=new Command('validate'); $validation->setDescription('Validate SBOM or report JSON offline');
        $validation->addArgument('file',InputArgument::REQUIRED,'JSON file');
        $validation->addOption('kind',null,InputOption::VALUE_REQUIRED,'sbom / report / waivers / diff / notes / template','sbom');
        $validation->setCode(static fn(InputInterface $in,OutputInterface $out): int => self::guard($out,static function() use($in,$out): int {
            $data=json_decode(Json::read($in->getArgument('file')),false,128,JSON_THROW_ON_ERROR);
            $result=Validation::validate($data,$in->getOption('kind'));
            $out->writeln(OutputFormatter::escape(Json::encode($result,true)));
            return $result['valid']?0:2;
        }));
        $app->add($validation);
        $diff=new Command('diff'); $diff->setDescription('Compare the findings of a baseline report.json with a current report.json');
        $diff->addArgument('baseline',InputArgument::REQUIRED,'Earlier report.json')->addArgument('current',InputArgument::REQUIRED,'Later report.json');
        $diff->addOption('output','o',InputOption::VALUE_REQUIRED,'Write the diff JSON to a file');
        $diff->addOption('fail-on-new',null,InputOption::VALUE_NONE,'Exit 1 for new affected vulnerabilities, denied licenses or security candidates');
        $diff->setCode(static fn(InputInterface $in,OutputInterface $out): int => self::guard($out,static function() use($in,$out): int {
            $result=Diff::reports(Diff::readReport($in->getArgument('baseline')),Diff::readReport($in->getArgument('current')));
            $text=Json::encode($result,true)."\n";
            $file=$in->getOption('output');
            if ($file!==null) {
                Json::write($file,$text); chmod($file,0600);
                $s=$result['summary'];
                $out->writeln(OutputFormatter::escape("{$s['new']} new; {$s['resolved']} resolved; {$s['changed']} changed; {$s['unchanged']} unchanged. Diff: $file"));
            } else { $out->write(OutputFormatter::escape($text),false,OutputInterface::OUTPUT_RAW); }
            return $in->getOption('fail-on-new') && Diff::failingNew($result)!==[]?1:0;
        }));
        $app->add($diff);
        $mcp=new Command('mcp'); $mcp->setDescription('Start the SecuLens Model Context Protocol (MCP) stdio server');
        $mcp->setCode(static function(InputInterface $in,OutputInterface $out): int {
            Mcp::runServer();
            return 0;
        });
        $app->add($mcp);
        $wizard=new Command('wizard'); $wizard->setDescription('Interactive English/Japanese setup');
        $wizard->addOption('lang',null,InputOption::VALUE_REQUIRED,'Wizard/report language: en / ja');
        $wizard->setCode(static function(InputInterface $in,OutputInterface $out): int {
            return self::guard($out,static function() use($in,$out): int {
                $w=new Wizard(STDIN,static function(string $text,bool $newline) use($out): void { $out->write(OutputFormatter::escape($text),$newline); });
                $options=$w->settings($in->getOption('lang'));
                if ($options===null) { return 0; }
                return $options['operation']==='scan'?self::runScan($options,$out):self::runGeneration($options,$out);
            });
        });
        $app->add($wizard); $app->setDefaultCommand('wizard');
        return $app;
    }
    private static function guard(OutputInterface $out,callable $operation): int
    {
        try { return $operation(); }
        catch (\Throwable $e) { $out->writeln('<error>'.OutputFormatter::escape($e->getMessage()).'</error>'); return 2; }
    }
    /** Options with layout values left null unless given on the command line, so a template can supply them. */
    private static function explicitLayout(InputInterface $in): array
    {
        $options=$in->getOptions();
        foreach (['lang','report-style','issuer'] as $name) { if (!$in->hasParameterOption('--'.$name,true)) { $options[$name]=null; } }
        return $options;
    }
    private static function runScan(array $options,OutputInterface $out): int
    {
        $result=Runner::scan($options);
        $out->writeln(OutputFormatter::escape(($result['language']==='ja'?'検査完了。レポート出力先: ':'Assessment complete. Reports: ').$options['output']));
        return $result['exitCode'];
    }
    private static function runGeneration(array $options,OutputInterface $out): int
    {
        Generator::generate($options['directory'],$options['format'],$options['output'],$options['syft']);
        $out->writeln(OutputFormatter::escape('SBOM saved: '.$options['output'])); return 0;
    }
}
