<?php

declare(strict_types=1);

namespace BEAR\Security;

use FilesystemIterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresOperatingSystem;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

use function dirname;
use function fclose;
use function file_put_contents;
use function json_decode;
use function mkdir;
use function proc_close;
use function proc_open;
use function rewind;
use function rmdir;
use function stream_get_contents;
use function sys_get_temp_dir;
use function tmpfile;
use function uniqid;
use function unlink;

use const PATH_SEPARATOR;
use const PHP_BINARY;

class CliTest extends TestCase
{
    private const SCAN = 'bear.security-scan';
    private const AUDIT = 'bear-security-audit';
    private const AI_RESPONSE = '{"scan_result":{"files_scanned":2,"vulnerabilities_found":1},"vulnerabilities":[{"file":"src/keep.php","line":1,"type":"XSS","severity":"HIGH","description":"Unescaped output"}]}';

    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/bear-security-cli-' . uniqid();
        mkdir($this->dir . '/src', 0777, true);
        file_put_contents($this->dir . '/src/keep.php', '<?php echo $_GET["name"];');
        file_put_contents($this->dir . '/src/skip.php', '<?php echo $_GET["name"];');
    }

    protected function tearDown(): void
    {
        $entries = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($this->dir, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST,
        );
        /** @var SplFileInfo $entry */
        foreach ($entries as $entry) {
            if ($entry->isDir()) {
                rmdir($entry->getPathname());

                continue;
            }

            unlink($entry->getPathname());
        }

        rmdir($this->dir);
    }

    public function testScanTakesOptionValuesAfterAnEqualsSign(): void
    {
        $run = $this->runBin(self::SCAN, ['--format=json', '--exclude=#skip#', $this->dir . '/src']);

        $this->assertSame(1, $run['exit']);
        $this->assertSame(1, $this->report($run['stdout'])['summary']['files_scanned']);
    }

    public function testScanOfCleanCodeExitsZero(): void
    {
        file_put_contents($this->dir . '/src/keep.php', '<?php echo "hello";');
        file_put_contents($this->dir . '/src/skip.php', '<?php echo "hello";');

        $run = $this->runBin(self::SCAN, ['--format=json', $this->dir . '/src']);

        $this->assertSame(0, $run['exit']);
        $this->assertSame(0, $this->report($run['stdout'])['summary']['total_vulnerabilities']);
    }

    public function testScanIgnoresAnUnknownOptionWithAWarning(): void
    {
        $run = $this->runBin(self::SCAN, ['--bogus', '--format=json', $this->dir . '/src']);

        $this->assertStringContainsString('Unknown option ignored: --bogus', $run['stderr']);
        $this->assertSame(1, $run['exit']);
        $this->assertSame(2, $this->report($run['stdout'])['summary']['files_scanned']);
    }

    /** @param list<string> $args */
    #[DataProvider('usageErrors')]
    public function testUsageErrorLeavesStdoutEmpty(string $bin, array $args, int $exit, string $message): void
    {
        $run = $this->runBin($bin, [...$args, $this->dir . '/src']);

        $this->assertSame($exit, $run['exit']);
        $this->assertStringContainsString($message, $run['stderr']);
        $this->assertSame('', $run['stdout']);
    }

    /** @return iterable<string, array{string, list<string>, int, string}> */
    public static function usageErrors(): iterable
    {
        yield 'scan: unknown format' => [self::SCAN, ['--format=nosuch'], 1, 'Unknown format: nosuch'];
        yield 'scan: format without a value' => [self::SCAN, ['--format='], 1, '--format requires a value'];
        yield 'scan: output followed by another option' => [self::SCAN, ['--output', '--quiet'], 1, '--output requires a value'];
        yield 'scan: exclude is not a regex' => [self::SCAN, ['-f', 'json', '--exclude=vendor'], 1, 'Invalid exclude pattern'];
        yield 'audit: unknown format' => [self::AUDIT, ['--format=nosuch'], 2, 'Unknown format: nosuch'];
        yield 'audit: output without a value' => [self::AUDIT, ['--output='], 2, '--output requires a value'];
        yield 'audit: output followed by another option' => [self::AUDIT, ['--output', '--format=json'], 2, '--output requires a value'];
    }

    #[RequiresOperatingSystem('Linux|Darwin')]
    public function testAuditJsonReportIsAloneOnStdout(): void
    {
        $run = $this->runBin(self::AUDIT, [$this->dir . '/src', '--format=json'], ['FAKE_CLAUDE_STDOUT' => self::AI_RESPONSE]);

        $summary = $this->report($run['stdout'])['summary'];
        $this->assertSame(1, $run['exit']);
        $this->assertSame(2, $summary['files_scanned']);
        $this->assertSame(1, $summary['high']);
        $this->assertStringContainsString('Authentication:', $run['stderr']);
    }

    #[RequiresOperatingSystem('Linux|Darwin')]
    public function testAuditFailsWhenTheOutputFileCannotBeWritten(): void
    {
        $run = $this->runBin(
            self::AUDIT,
            [$this->dir . '/src', '--format=sarif', '--output=' . $this->dir . '/missing/audit.sarif'],
            ['FAKE_CLAUDE_STDOUT' => self::AI_RESPONSE],
        );

        $this->assertSame(2, $run['exit']);
        $this->assertStringContainsString('Failed to write output', $run['stderr']);
    }

    /**
     * Runs a bin script with tests/Fake/bin/claude as the only claude on PATH and no API key.
     *
     * @param list<string>          $args
     * @param array<string, string> $env
     *
     * @return array{exit: int, stdout: string, stderr: string}
     */
    private function runBin(string $bin, array $args, array $env = []): array
    {
        $stdout = tmpfile();
        $stderr = tmpfile();
        $this->assertIsResource($stdout);
        $this->assertIsResource($stderr);

        $process = proc_open(
            [PHP_BINARY, dirname(__DIR__) . '/bin/' . $bin, ...$args],
            [0 => ['pipe', 'r'], 1 => $stdout, 2 => $stderr],
            $pipes,
            $this->dir,
            ['PATH' => __DIR__ . '/Fake/bin' . PATH_SEPARATOR . '/usr/bin' . PATH_SEPARATOR . '/bin'] + $env,
        );
        $this->assertIsResource($process);
        fclose($pipes[0]);
        $exit = proc_close($process);
        rewind($stdout);
        rewind($stderr);

        return ['exit' => $exit, 'stdout' => (string) stream_get_contents($stdout), 'stderr' => (string) stream_get_contents($stderr)];
    }

    /** @return array{summary: array<string, mixed>} */
    private function report(string $stdout): array
    {
        $report = json_decode($stdout, true);
        $this->assertIsArray($report, 'stdout is not a JSON report: ' . $stdout);
        $this->assertIsArray($report['summary'] ?? null);

        /** @var array{summary: array<string, mixed>} $report */
        return $report;
    }
}
