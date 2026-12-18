<?php

declare(strict_types=1);

namespace BEAR\Security;

use BEAR\Security\Detector\AbstractDetector;
use BEAR\Security\Detector\CommandInjectionDetector;
use BEAR\Security\Detector\DangerousFunctionDetector;
use BEAR\Security\Detector\PathTraversalDetector;
use BEAR\Security\Detector\SessionSecurityDetector;
use BEAR\Security\Detector\SqlInjectionDetector;
use BEAR\Security\Detector\XssDetector;
use BEAR\Security\Output\ConsoleOutput;
use BEAR\Security\Output\JsonOutput;
use PHPUnit\Framework\TestCase;
use RuntimeException;

use function array_filter;
use function array_map;
use function count;
use function json_decode;

class ScannerTest extends TestCase
{
    private Scanner $scanner;

    protected function setUp(): void
    {
        $this->scanner = new Scanner();
    }

    public function testScannerCreatesDefaultDetectors(): void
    {
        $detectors = $this->scanner->getDetectors();
        $this->assertCount(14, $detectors);
    }

    public function testScanVulnerableFile(): void
    {
        $vulnerableFile = __DIR__ . '/Fake/VulnerableCode.php';
        $vulnerabilities = $this->scanner->scanFile($vulnerableFile);

        $this->assertNotEmpty($vulnerabilities);
        $this->assertContainsOnlyInstancesOf(VulnerabilityInterface::class, $vulnerabilities);
    }

    public function testScanSafeFile(): void
    {
        $safeFile = __DIR__ . '/Fake/SafeCode.php';
        $vulnerabilities = $this->scanner->scanFile($safeFile);

        // Safe code should have minimal or no critical vulnerabilities
        $critical = array_filter(
            $vulnerabilities,
            static fn (VulnerabilityInterface $v) => $v->getSeverity() === VulnerabilityInterface::SEVERITY_CRITICAL,
        );

        $this->assertEmpty($critical);
    }

    public function testScanDirectory(): void
    {
        $result = $this->scanner->scanDirectory(__DIR__ . '/Fake');

        $this->assertInstanceOf(ScanResult::class, $result);
        $this->assertGreaterThan(0, $result->getFilesScanned());
        $this->assertGreaterThan(0, $result->getScanTime());
    }

    public function testScanResultCounts(): void
    {
        $result = $this->scanner->scanDirectory(__DIR__ . '/Fake');

        $this->assertSame(
            $result->getVulnerabilityCount(),
            $result->getCriticalCount() + $result->getHighCount() + $result->getMediumCount() + $result->getLowCount(),
        );
    }

    public function testSqlInjectionDetector(): void
    {
        $detector = new SqlInjectionDetector();
        $code = '<?php $pdo->query("SELECT * FROM users WHERE id = " . $_GET["id"]);';

        $vulnerabilities = $detector->scan('test.php', $code);

        $this->assertNotEmpty($vulnerabilities);
        $this->assertStringContainsString('SQL', $vulnerabilities[0]->getType());
    }

    public function testXssDetector(): void
    {
        $detector = new XssDetector();
        $code = '<?php echo $_GET["message"];';

        $vulnerabilities = $detector->scan('test.php', $code);

        $this->assertNotEmpty($vulnerabilities);
        $this->assertStringContainsString('XSS', $vulnerabilities[0]->getType());
    }

    public function testCommandInjectionDetector(): void
    {
        $detector = new CommandInjectionDetector();
        $code = '<?php exec("ls " . $_GET["path"]);';

        $vulnerabilities = $detector->scan('test.php', $code);

        $this->assertNotEmpty($vulnerabilities);
        $this->assertStringContainsString('COMMAND', $vulnerabilities[0]->getType());
    }

    public function testPathTraversalDetector(): void
    {
        $detector = new PathTraversalDetector();
        $code = '<?php include($_GET["page"]);';

        $vulnerabilities = $detector->scan('test.php', $code);

        $this->assertNotEmpty($vulnerabilities);
        $this->assertStringContainsString('PATH', $vulnerabilities[0]->getType());
    }

    public function testDangerousFunctionDetector(): void
    {
        $detector = new DangerousFunctionDetector();
        $code = '<?php eval($_POST["code"]);';

        $vulnerabilities = $detector->scan('test.php', $code);

        $this->assertNotEmpty($vulnerabilities);
    }

    public function testSessionSecurityDetector(): void
    {
        $detector = new SessionSecurityDetector();
        $code = '<?php session_id($_GET["sid"]);';

        $vulnerabilities = $detector->scan('test.php', $code);

        $this->assertNotEmpty($vulnerabilities);
        $this->assertStringContainsString('SESSION', $vulnerabilities[0]->getType());
    }

    public function testExcludePatterns(): void
    {
        $this->scanner->setExcludePatterns(['/Fake/']);
        $result = $this->scanner->scanDirectory(__DIR__);

        // Should not scan files in Fake directory
        $files = array_map(
            static fn (VulnerabilityInterface $v) => $v->getFile(),
            $result->getVulnerabilities(),
        );

        foreach ($files as $file) {
            $this->assertStringNotContainsString('/Fake/', $file);
        }
    }

    public function testConsoleOutput(): void
    {
        $result = $this->scanner->scanDirectory(__DIR__ . '/Fake');
        $output = new ConsoleOutput(false);

        $formatted = $output->format($result);

        $this->assertStringContainsString('issues found', $formatted);
        $this->assertStringContainsString('Scanned', $formatted);
    }

    public function testJsonOutput(): void
    {
        $result = $this->scanner->scanDirectory(__DIR__ . '/Fake');
        $output = new JsonOutput();

        $json = $output->format($result);
        $data = json_decode($json, true);

        $this->assertIsArray($data);
        $this->assertArrayHasKey('summary', $data);
        $this->assertArrayHasKey('vulnerabilities', $data);
    }

    public function testVulnerabilityToArray(): void
    {
        $vulnerabilities = $this->scanner->scanFile(__DIR__ . '/Fake/VulnerableCode.php');

        if (count($vulnerabilities) > 0 && $vulnerabilities[0] instanceof Vulnerability) {
            $array = $vulnerabilities[0]->toArray();

            $this->assertArrayHasKey('type', $array);
            $this->assertArrayHasKey('severity', $array);
            $this->assertArrayHasKey('file', $array);
            $this->assertArrayHasKey('line', $array);
            $this->assertArrayHasKey('description', $array);
        } else {
            $this->markTestSkipped('No vulnerabilities found to test');
        }
    }

    public function testScanResultToArray(): void
    {
        $result = $this->scanner->scanDirectory(__DIR__ . '/Fake');
        $array = $result->toArray();

        $this->assertArrayHasKey('summary', $array);
        $this->assertArrayHasKey('vulnerabilities', $array);
        $this->assertIsArray($array['summary']);
        $this->assertArrayHasKey('files_scanned', $array['summary']);
        $this->assertArrayHasKey('total_vulnerabilities', $array['summary']);
    }

    public function testHasCriticalOrHigh(): void
    {
        $result = $this->scanner->scanDirectory(__DIR__ . '/Fake');

        if ($result->getCriticalCount() > 0 || $result->getHighCount() > 0) {
            $this->assertTrue($result->hasCriticalOrHigh());
        } else {
            $this->assertFalse($result->hasCriticalOrHigh());
        }
    }

    public function testCustomDetector(): void
    {
        $scanner = new Scanner([new SqlInjectionDetector()]);
        $detectors = $scanner->getDetectors();

        $this->assertCount(1, $detectors);
        $this->assertInstanceOf(SqlInjectionDetector::class, $detectors[0]);
    }

    public function testAddDetector(): void
    {
        $this->scanner->addDetector(new SqlInjectionDetector());
        $detectors = $this->scanner->getDetectors();

        // 14 default + 1 added
        $this->assertCount(15, $detectors);
    }

    public function testSetIncludeExtensions(): void
    {
        $this->scanner->setIncludeExtensions(['php']);
        $result = $this->scanner->scanDirectory(__DIR__ . '/Fake');

        $this->assertGreaterThan(0, $result->getFilesScanned());
    }

    public function testFileThatCannotBeReadIsAnError(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Failed to read file');

        $this->scanner->scanFile(__DIR__ . '/Fake/Missing.php');
    }

    public function testInvalidExcludePatternIsAnError(): void
    {
        $this->scanner->setExcludePatterns(['#/Fake/#', 'vendor']);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Invalid exclude pattern');

        $this->scanner->scanDirectory(__DIR__ . '/Fake');
    }

    public function testDetectorPatternThatFailsIsAnErrorNamingTheFile(): void
    {
        $detector = new class extends AbstractDetector {
            /** @var array<string, array{pattern: string, severity: string, description: string, recommendation: string}> */
            protected array $patterns = [
                'BROKEN' => ['pattern' => '/(unclosed/', 'severity' => 'high', 'description' => 'd', 'recommendation' => 'r'],
            ];

            public function getName(): string
            {
                return 'broken';
            }
        };

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessageMatches('/SafeCode\.php.*missing closing parenthesis/');

        (new Scanner([$detector]))->scanFile(__DIR__ . '/Fake/SafeCode.php');
    }

    public function testFileThatExhaustsTheBacktrackLimitIsStillScanned(): void
    {
        $expected = $this->scanner->scanFile(__DIR__ . '/Fake/VulnerableCode.php');
        $limit = (string) ini_get('pcre.backtrack_limit');
        ini_set('pcre.backtrack_limit', '10');

        try {
            $found = $this->scanner->scanFile(__DIR__ . '/Fake/VulnerableCode.php');
            $limitAfterScan = ini_get('pcre.backtrack_limit');
        } finally {
            ini_set('pcre.backtrack_limit', $limit);
        }

        $this->assertEquals($expected, $found);
        $this->assertSame('10', $limitAfterScan);
    }
}
