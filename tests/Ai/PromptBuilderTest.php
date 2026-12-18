<?php

declare(strict_types=1);

namespace BEAR\Security\Ai;

use BEAR\Security\VulnerabilityInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

use function json_encode;

use const JSON_THROW_ON_ERROR;

class PromptBuilderTest extends TestCase
{
    private const VULNERABILITY = [
        'file' => 'src/User.php',
        'line' => 28,
        'type' => 'SQL_INJECTION',
        'severity' => 'HIGH',
        'description' => 'Direct SQL concatenation',
    ];

    public function testSeverityIsReturnedAsAScannerSeverity(): void
    {
        $parsed = (new PromptBuilder())->parseResponse(json_encode([
            'scan_result' => ['files_scanned' => 1, 'vulnerabilities_found' => 1],
            'vulnerabilities' => [self::VULNERABILITY],
        ], JSON_THROW_ON_ERROR));

        $this->assertSame(VulnerabilityInterface::SEVERITY_HIGH, $parsed['vulnerabilities'][0]['severity']);
    }

    public function testReportedCountThatDriftsFromTheListIsAccepted(): void
    {
        $parsed = (new PromptBuilder())->parseResponse(json_encode([
            'scan_result' => ['files_scanned' => 1, 'vulnerabilities_found' => 3],
            'vulnerabilities' => [self::VULNERABILITY, ['code' => null] + self::VULNERABILITY],
        ], JSON_THROW_ON_ERROR));

        $this->assertCount(2, $parsed['vulnerabilities']);
        $this->assertArrayNotHasKey('code', $parsed['vulnerabilities'][1]);
    }

    #[DataProvider('invalidResponses')]
    public function testInvalidResponseIsAnError(string $response, string $message): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage($message);

        (new PromptBuilder())->parseResponse($response);
    }

    /** @return iterable<string, array{string, string}> */
    public static function invalidResponses(): iterable
    {
        /** @param array<string, mixed> $vulnerability */
        $with = static fn (array $vulnerability): string => json_encode(['vulnerabilities' => [$vulnerability]], JSON_THROW_ON_ERROR);

        yield 'cut off mid-object' => ['{"vulnerabilities":[{"file":"src/User.php","li', 'Failed to parse'];
        yield 'not an object' => ['"no issues"', 'no "vulnerabilities" list'];
        yield 'no vulnerabilities key' => ['{"scan_result":{"files_scanned":3,"vulnerabilities_found":0}}', 'no "vulnerabilities" list'];
        yield 'vulnerability is not an object' => ['{"vulnerabilities":["SQL_INJECTION"]}', 'vulnerability #0'];
        yield 'line is a string' => [$with(['line' => '28'] + self::VULNERABILITY), 'integer "line"'];
        yield 'type is missing' => [$with(['type' => null] + self::VULNERABILITY), 'vulnerability #0'];
        yield 'severity is unknown' => [$with(['severity' => 'BANANA'] + self::VULNERABILITY), 'unknown severity "BANANA"'];
        yield 'reports vulnerabilities but lists none' => [
            '{"scan_result":{"files_scanned":0,"vulnerabilities_found":10},"vulnerabilities":[]}',
            'reports 10 vulnerabilities but lists none',
        ];
    }
}
