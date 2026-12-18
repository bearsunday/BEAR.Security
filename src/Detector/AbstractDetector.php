<?php

declare(strict_types=1);

namespace BEAR\Security\Detector;

use BEAR\Security\DetectorInterface;
use BEAR\Security\Vulnerability;
use RuntimeException;

use function array_slice;
use function count;
use function error_clear_last;
use function error_get_last;
use function explode;
use function implode;
use function ini_get;
use function ini_set;
use function max;
use function min;
use function preg_last_error;
use function preg_last_error_msg;
use function preg_match;
use function preg_match_all;
use function sprintf;
use function substr;
use function substr_count;
use function trim;

use const PREG_BACKTRACK_LIMIT_ERROR;
use const PREG_INTERNAL_ERROR;
use const PREG_OFFSET_CAPTURE;

/**
 * Abstract base class for vulnerability detectors
 */
abstract class AbstractDetector implements DetectorInterface
{
    /** Some built-in patterns exhaust PHP's default limit on large real-world files */
    private const LARGE_FILE_BACKTRACK_LIMIT = 10_000_000;

    /** @var array<string, array{pattern: string, severity: string, description: string, recommendation: string}> */
    protected array $patterns = [];

    abstract public function getName(): string;

    /**
     * {@inheritDoc}
     */
    public function scan(string $filePath, string $content): array
    {
        $vulnerabilities = [];
        $lines = explode("\n", $content);

        foreach ($this->patterns as $type => $config) {
            try {
                $matches = $this->findMatches($content, $config['pattern'], $lines);
            } catch (RuntimeException $e) {
                throw new RuntimeException(sprintf('Failed to scan %s: %s', $filePath, $e->getMessage()), 0, $e);
            }

            foreach ($matches as $match) {
                // Skip if @security-ignore comment is present
                if ($this->isIgnored($lines, $match['line'], $type)) {
                    continue;
                }

                $vulnerabilities[] = new Vulnerability(
                    $type,
                    $config['severity'],
                    $filePath,
                    $match['line'],
                    $config['description'],
                    $match['code'],
                    $config['recommendation'],
                );
            }
        }

        return $vulnerabilities;
    }

    /**
     * Find all pattern matches in content
     *
     * @param string[] $lines
     *
     * @return array<int, array{line: int, code: string}>
     */
    protected function findMatches(string $content, string $pattern, array $lines): array
    {
        $matches = [];
        error_clear_last();
        $result = @preg_match_all($pattern, $content, $found, PREG_OFFSET_CAPTURE);

        $limit = $result === false && preg_last_error() === PREG_BACKTRACK_LIMIT_ERROR ? (string) ini_get('pcre.backtrack_limit') : null;
        if ($limit !== null && (int) $limit < self::LARGE_FILE_BACKTRACK_LIMIT) {
            ini_set('pcre.backtrack_limit', (string) self::LARGE_FILE_BACKTRACK_LIMIT);
            try {
                $result = @preg_match_all($pattern, $content, $found, PREG_OFFSET_CAPTURE);
            } finally {
                ini_set('pcre.backtrack_limit', $limit);
            }
        }

        if ($result === false) {
            // A pattern that does not compile reports why only through the PHP warning
            $reason = preg_last_error() === PREG_INTERNAL_ERROR ? (error_get_last()['message'] ?? preg_last_error_msg()) : preg_last_error_msg();
            throw new RuntimeException(sprintf('Pattern %s failed: %s', $pattern, $reason));
        }

        if ($result === 0) {
            return [];
        }

        foreach ($found[0] as $match) {
            $offset = $match[1];
            $lineNumber = $this->getLineNumber($content, $offset);
            $codeSnippet = $this->getCodeSnippet($lines, $lineNumber);

            $matches[] = [
                'line' => $lineNumber,
                'code' => $codeSnippet,
            ];
        }

        return $matches;
    }

    /**
     * Get line number from character offset
     */
    protected function getLineNumber(string $content, int $offset): int
    {
        $substring = substr($content, 0, $offset);

        return substr_count($substring, "\n") + 1;
    }

    /**
     * Get code snippet around the given line
     *
     * @param string[] $lines
     */
    protected function getCodeSnippet(array $lines, int $lineNumber, int $context = 2): string
    {
        $start = max(0, $lineNumber - $context - 1);
        $length = min(count($lines) - $start, $context * 2 + 1);
        $snippet = array_slice($lines, $start, $length);

        return trim(implode("\n", $snippet));
    }

    /**
     * Check if a vulnerability is ignored by @security-ignore comment
     *
     * Supports (same line only, similar in spirit to PHPStan's inline ignore comments):
     * - // @security-ignore (ignores all types)
     * - // @security-ignore TYPE (ignores specific type)
     * - // @security-ignore TYPE: reason (with optional reason)
     *
     * @param string[] $lines
     */
    protected function isIgnored(array $lines, int $lineNumber, string $type): bool
    {
        // Check same line only (0-indexed)
        $index = $lineNumber - 1;

        if ($index < 0 || ! isset($lines[$index])) {
            return false;
        }

        $line = $lines[$index];

        // Match @security-ignore with optional type
        if (preg_match('/@security-ignore(?:\s+(\S+))?/', $line, $matches)) {
            // No type specified = ignore all
            if (! isset($matches[1])) {
                return true;
            }

            // Check if type matches (strip colon if present)
            $ignoreType = rtrim($matches[1], ':');
            if ($ignoreType === $type) {
                return true;
            }
        }

        return false;
    }
}
