<?php
declare(strict_types=1);
namespace SecuLens\Tests;

use PHPUnit\Framework\TestCase;
use SecuLens\Mcp;

final class McpTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        $this->root = dirname(__DIR__);
    }

    public function testInitialize(): void
    {
        $res = Mcp::handleRequest([
            'jsonrpc' => '2.0',
            'id' => 1,
            'method' => 'initialize',
            'params' => [
                'protocolVersion' => '2024-11-05',
                'clientInfo' => ['name' => 'test-client'],
            ],
        ]);

        self::assertSame(1, $res['id']);
        self::assertSame('2024-11-05', $res['result']['protocolVersion']);
        self::assertSame('seculens-php', $res['result']['serverInfo']['name']);
    }

    public function testToolsList(): void
    {
        $res = Mcp::handleRequest([
            'jsonrpc' => '2.0',
            'id' => 2,
            'method' => 'tools/list',
        ]);

        self::assertSame(2, $res['id']);
        $names = array_column($res['result']['tools'], 'name');
        self::assertContains('seculens_scan', $names);
        self::assertContains('seculens_analyze', $names);
        self::assertContains('seculens_check_license', $names);
        self::assertContains('seculens_generate_report', $names);
    }

    public function testCheckLicense(): void
    {
        $res = Mcp::handleRequest([
            'jsonrpc' => '2.0',
            'id' => 3,
            'method' => 'tools/call',
            'params' => [
                'name' => 'seculens_check_license',
                'arguments' => [
                    'expression' => 'MIT OR Apache-2.0',
                    'allow' => ['MIT'],
                ],
            ],
        ]);

        self::assertSame(3, $res['id']);
        self::assertFalse($res['result']['isError']);
        $data = json_decode($res['result']['content'][0]['text'], true);
        self::assertSame('allowed', $data['status']);
    }

    public function testScanOffline(): void
    {
        $res = Mcp::handleRequest([
            'jsonrpc' => '2.0',
            'id' => 4,
            'method' => 'tools/call',
            'params' => [
                'name' => 'seculens_scan',
                'arguments' => [
                    'sbomPath' => $this->root . '/examples/cyclonedx.json',
                    'dbPath' => $this->root . '/examples/database.json',
                    'policy' => ['allow' => ['MIT', 'Apache-2.0']],
                ],
            ],
        ]);

        self::assertSame(4, $res['id']);
        self::assertFalse($res['result']['isError']);
        $data = json_decode($res['result']['content'][0]['text'], true);
        self::assertGreaterThan(0, $data['summary']['components']);
        self::assertIsArray($data['findings']);
    }

    public function testScanChecksLockfileDirAndRejectsInvalidCoolOff(): void
    {
        $dir = sys_get_temp_dir().'/seculens-mcp-'.bin2hex(random_bytes(6)); mkdir($dir);
        file_put_contents($dir.'/composer.lock', json_encode(['packages' => [['name' => 'acme/http', 'dist' => ['url' => 'http://mirror.example/a.zip']]]], JSON_UNESCAPED_SLASHES));
        $call = fn(array $extra): array => Mcp::handleRequest(['jsonrpc' => '2.0', 'id' => 9, 'method' => 'tools/call', 'params' => ['name' => 'seculens_scan', 'arguments' => [
            'sbomPath' => $this->root.'/examples/cyclonedx.json', 'dbPath' => $this->root.'/examples/database.json', 'lockfileDir' => $dir, ...$extra,
        ]]]);
        try {
            $ok = $call([]);
            self::assertFalse($ok['result']['isError']);
            self::assertContains('SC-INSECURE-REGISTRY-URL', array_column(json_decode($ok['result']['content'][0]['text'], true)['findings'], 'ruleId'));
            self::assertNotEmpty(json_decode($ok['result']['content'][0]['text'], true)['limitations']);
            Mcp::$releaseDates = static fn(): array => [];
            try { $offline = json_decode($call(['coolOffDays' => 7])['result']['content'][0]['text'], true); } finally { Mcp::$releaseDates = null; }
            self::assertContains(\SecuLens\Integrity::COOL_OFF_LIMITATION, $offline['limitations']);
            foreach ([0, 1.5, 'x'] as $days) {
                $bad = $call(['coolOffDays' => $days]);
                self::assertTrue($bad['result']['isError']);
                self::assertStringContainsString('Cool-off must be a whole number', $bad['result']['content'][0]['text']);
            }
        } finally { unlink($dir.'/composer.lock'); rmdir($dir); }
    }
}
