# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.1] - 2026-12-18

### Fixed
- `bear.security-scan` and `bear-security-audit` accept `--option=value` as well as `--option value`. An unknown `--format` or an option without its value is an error (exit 1 for scan, 2 for audit); an unknown option is reported on stderr and ignored. Pass a value that starts with `-` as `--option=value`.
- A scan stops with an error when a file cannot be read, a detector pattern fails, or an `--exclude` pattern is not a valid regex. A pattern that exceeds PCRE's backtrack limit is retried with a higher limit; exclude a file that still cannot be scanned with `--exclude`.
- `bear-security-audit --format json|sarif` writes only the report to stdout; progress and token usage go to stderr. The JSON report has the real `files_scanned`, and severities are normalized so the JSON counts and SARIF levels are correct.
- `bear-security-audit` exits 2 when `--output` cannot be written, a file cannot be read, or the AI response is truncated, malformed, or reports vulnerabilities without listing any.
- `bear-security-audit` runs the Claude CLI with `--tools ""` and `--strict-mcp-config` in place of `--dangerously-skip-permissions`. Update the Claude CLI if it does not know `--tools`.
- `SecurityChecklistReport::generate()` reports only the given result when called more than once on one instance.

## [0.4.0] - 2026-11-11

### Changed
- `bear/security` now requires `vimeo/psalm` 7.3 or later; the Psalm 6 taint internals it used (`Psalm\Internal\DataFlow\TaintSource`, `Psalm\Type\TaintKindGroup`) are gone in Psalm 7. Projects still on Psalm 6 should upgrade first with `composer require --dev vimeo/psalm:^7.3 -W`.
- `bear/security` now requires PHP 8.2 or later.
- `bear/security` now also rejects `vimeo/psalm` 8.0 and later (only Psalm 7.x is supported); the plugin uses Psalm internals that are expected to change again in Psalm 8.

## [0.3.0] - 2026-01-06

### Added
- `@security-ignore` inline comment suppression for false positives
  - `// @security-ignore` - suppresses all types
  - `// @security-ignore TYPE` - suppresses specific type
  - `// @security-ignore TYPE: reason` - with optional reason
- Expanded SafeCode.php test patterns from 6 to 30+ patterns
- Documentation for `@security-ignore` in README.md and SKILL.md

### Changed
- Unified `@security-ignore` to same-line only (like `@phpstan-ignore-line`)
- Optimized AbstractDetector to avoid duplicate `explode()` calls

### Fixed
- Removed dead code in `isIgnored()` method
- Cleaned up Psalm plugin code

## [0.2.0] - 2025-12-30

### Added
- Claude CLI support for AI Auditor (Max plan)
- Psalm taint annotations for Aura.Sql ExtendedPdoInterface
- Comprehensive performance benchmark suite
- DAST CLI improvements and GitHub Pages documentation
- Psalm taint plugin for BEAR.Sunday ResourceObject

## [0.1.2] - 2025-12-29

### Fixed
- CodeRabbit nitpick comments addressed

## [0.1.1] - 2025-12-29

### Fixed
- Minor fixes and improvements

## [0.1.0] - 2025-12-29

### Added
- Initial release
- SAST scanner with 14 vulnerability detectors
- DAST scanner for dynamic testing
- AI Auditor with Claude API integration
- Multiple output formats (Console, JSON, SARIF, HTML)
- OWASP Top 10 coverage reporting
