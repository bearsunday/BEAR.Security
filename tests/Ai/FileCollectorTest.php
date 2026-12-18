<?php

declare(strict_types=1);

namespace BEAR\Security\Ai;

use PHPUnit\Framework\TestCase;
use RuntimeException;

use function chmod;
use function file_put_contents;
use function is_readable;
use function mkdir;
use function rmdir;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;

class FileCollectorTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/bear-security-' . uniqid();
        mkdir($this->dir);
        file_put_contents($this->dir . '/locked.php', '<?php echo $_GET["name"];');
        chmod($this->dir . '/locked.php', 0000);
    }

    protected function tearDown(): void
    {
        unlink($this->dir . '/locked.php');
        rmdir($this->dir);
    }

    public function testUnreadableFileIsAnError(): void
    {
        if (is_readable($this->dir . '/locked.php')) {
            $this->markTestSkipped('This user can read a file without read permission.');
        }

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('locked.php');

        (new FileCollector())->collect($this->dir);
    }
}
