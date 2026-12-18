<?php

declare(strict_types=1);

namespace BEAR\Security\Ai;

use RuntimeException;

use function fclose;
use function file_exists;
use function fwrite;
use function getenv;
use function is_resource;
use function is_string;
use function proc_close;
use function proc_open;
use function rewind;
use function shell_exec;
use function stream_get_contents;
use function strlen;
use function tmpfile;
use function trim;

/**
 * Claude CLI adapter for Max plan users
 *
 * Uses the `claude` CLI tool instead of direct API calls,
 * allowing Max plan subscribers to use AI auditor without API key.
 */
final class ClaudeCliAdapter
{
    private string $claudePath;

    public function __construct(?string $claudePath = null)
    {
        $this->claudePath = $claudePath ?? $this->findClaudeCli();
    }

    /**
     * Check if Claude CLI is available and authenticated
     */
    public static function isAvailable(): bool
    {
        $output = shell_exec('which claude 2>/dev/null');

        if (! is_string($output) || trim($output) === '') {
            return false;
        }

        // Check if authenticated by running a simple command
        $checkOutput = shell_exec('claude --version 2>/dev/null');

        return is_string($checkOutput) && trim($checkOutput) !== '';
    }

    /**
     * Send prompt to Claude CLI and get response
     */
    public function send(string $prompt): string
    {
        // stdin and stderr are files: only stdout is read while the CLI runs, so no pipe can fill and block it
        $stdin = tmpfile();
        $stderr = tmpfile();
        if ($stdin === false || $stderr === false) {
            throw new RuntimeException('Failed to create temp file for prompt');
        }

        if (fwrite($stdin, $prompt) !== strlen($prompt)) {
            throw new RuntimeException('Failed to write the prompt to a temp file');
        }

        rewind($stdin);

        // The prompt carries the audited source, so the CLI gets no tools and no MCP servers
        $process = proc_open(
            [$this->claudePath, '--print', '--tools', '', '--strict-mcp-config'],
            [0 => $stdin, 1 => ['pipe', 'w'], 2 => $stderr],
            $pipes,
        );

        if (! is_resource($process)) {
            throw new RuntimeException('Failed to start Claude CLI process');
        }

        $stdout = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        $exitCode = proc_close($process);

        if ($exitCode !== 0) {
            rewind($stderr);
            $error = trim((string) stream_get_contents($stderr));
            if ($error === '') {
                $error = trim((string) $stdout);
            }

            throw new RuntimeException('Claude CLI failed: ' . ($error !== '' ? $error : "exit code {$exitCode}"));
        }

        if (! is_string($stdout) || $stdout === '') {
            throw new RuntimeException('Empty response from Claude CLI');
        }

        return $stdout;
    }

    private function findClaudeCli(): string
    {
        $output = shell_exec('which claude 2>/dev/null');

        if (is_string($output) && trim($output) !== '') {
            return trim($output);
        }

        // Common installation paths
        $home = getenv('HOME');
        $paths = [
            '/usr/local/bin/claude',
            '/opt/homebrew/bin/claude',
        ];

        if (is_string($home) && $home !== '') {
            $paths[] = $home . '/.local/bin/claude';
        }

        foreach ($paths as $path) {
            if (file_exists($path)) {
                return $path;
            }
        }

        throw new RuntimeException(
            'Claude CLI not found. Install it with: npm install -g @anthropic-ai/claude-code'
        );
    }
}
