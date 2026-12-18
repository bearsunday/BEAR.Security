<?php

declare(strict_types=1);

namespace BEAR\Security\Ai;

use PHPUnit\Framework\Attributes\RequiresOperatingSystem;
use PHPUnit\Framework\TestCase;
use RuntimeException;

use function chmod;
use function copy;
use function dirname;
use function file_get_contents;
use function mkdir;
use function putenv;
use function rmdir;
use function sys_get_temp_dir;
use function tempnam;
use function uniqid;
use function unlink;

#[RequiresOperatingSystem('Linux|Darwin')]
class ClaudeCliAdapterTest extends TestCase
{
    private const FAKE_CLI = __DIR__ . '/../Fake/bin/claude';

    private string $log;

    protected function setUp(): void
    {
        $this->log = (string) tempnam(sys_get_temp_dir(), 'fake_claude_');
        putenv('FAKE_CLAUDE_LOG=' . $this->log);
        putenv('FAKE_CLAUDE_STDOUT={"vulnerabilities":[]}');
    }

    protected function tearDown(): void
    {
        unlink($this->log);
        foreach (['FAKE_CLAUDE_LOG', 'FAKE_CLAUDE_STDOUT', 'FAKE_CLAUDE_STDERR', 'FAKE_CLAUDE_EXIT'] as $name) {
            putenv($name);
        }
    }

    public function testPromptGoesToStdinOfACliWithoutToolsOrPermissionBypass(): void
    {
        $response = (new ClaudeCliAdapter(self::FAKE_CLI))->send("audit this\n<?php echo 1;");

        $this->assertSame('{"vulnerabilities":[]}', $response);
        $this->assertSame(
            "arg=--print\narg=--tools\narg=\narg=--strict-mcp-config\nstdin=audit this\n<?php echo 1;",
            file_get_contents($this->log),
        );
    }

    public function testStderrIsKeptOutOfTheResponse(): void
    {
        putenv('FAKE_CLAUDE_STDERR=Warning: settings file ignored');

        $this->assertSame('{"vulnerabilities":[]}', (new ClaudeCliAdapter(self::FAKE_CLI))->send('prompt'));
    }

    public function testFailureReportsWhatTheCliWroteToStderr(): void
    {
        putenv('FAKE_CLAUDE_STDERR=Not logged in');
        putenv('FAKE_CLAUDE_EXIT=1');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Not logged in');

        (new ClaudeCliAdapter(self::FAKE_CLI))->send('prompt');
    }

    public function testCliPathMayContainSpaces(): void
    {
        $cli = sys_get_temp_dir() . '/fake claude ' . uniqid() . '/claude';
        mkdir(dirname($cli));
        copy(self::FAKE_CLI, $cli);
        chmod($cli, 0755);

        try {
            $this->assertSame('{"vulnerabilities":[]}', (new ClaudeCliAdapter($cli))->send('prompt'));
        } finally {
            unlink($cli);
            rmdir(dirname($cli));
        }
    }
}
