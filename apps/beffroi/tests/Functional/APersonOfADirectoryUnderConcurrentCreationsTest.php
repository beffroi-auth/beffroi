<?php

declare(strict_types=1);

namespace App\Tests\Functional;

use function array_fill;
use function array_map;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Port\UserRepositoryInterface;
use Doctrine\DBAL\Connection;
use const PHP_BINARY;
use PHPUnit\Framework\Attributes\Test;
use function count;
use function sort;
use function sprintf;
use function str_contains;
use Symfony\Component\Process\Process;

/**
 * spec/scim.md P-14, decision 0063: several servers create, for a directory, persons of one address at once, each on a
 * connection of its own, and the lock of the address leaves one of them holding it.
 */
final class APersonOfADirectoryUnderConcurrentCreationsTest extends BrowserTestCase
{
    private const int SERVERS = 6;

    private const int BARRIER = 1417;

    private const string ADDRESS = 'it@acme.example';

    #[Test]
    public function creationsOfOneAddressAtOnceEndWithOnePersonHoldingIt(): void
    {
        // Given
        self::user('first');
        $servers = $this->serversReady();

        // When
        $exits = self::released($servers);

        // Then
        sort($exits);
        static::assertSame(
            [[0, ...array_fill(0, self::SERVERS - 1, 3)], 1],
            [$exits, count(self::service('test.beffroi.users', UserRepositoryInterface::class)->findAllByEmail(self::tenant(), new EmailAddress(self::ADDRESS)))],
        );
    }

    /**
     * The barrier is taken before any server starts, and released once each one said it was ready.
     *
     * @return list<Process>
     */
    private function serversReady(): array
    {
        self::database()->executeQuery('SELECT pg_advisory_lock(:barrier)', ['barrier' => self::BARRIER]);
        $servers = [];
        for ($started = 0; $started < self::SERVERS; ++$started) {
            $server = new Process([PHP_BINARY, __DIR__ . '/Directory/create-a-person.php', sprintf('person-%d', $started), self::ADDRESS, (string) self::BARRIER]);
            $server->setTimeout(120);
            $server->start();
            $servers[] = $server;
        }
        foreach ($servers as $server) {
            $server->waitUntil(static fn (string $type, string $output): bool => str_contains($output, 'ready'));
        }

        return $servers;
    }

    /**
     * @param list<Process> $servers
     *
     * @return list<int|null>
     */
    private static function released(array $servers): array
    {
        self::database()->executeQuery('SELECT pg_advisory_unlock(:barrier)', ['barrier' => self::BARRIER]);

        return array_map(static function (Process $server): ?int {
            $server->wait();
            static::assertContains($server->getExitCode(), [0, 3], $server->getErrorOutput() . $server->getOutput());

            return $server->getExitCode();
        }, $servers);
    }

    private static function database(): Connection
    {
        return self::service('doctrine.dbal.default_connection', Connection::class);
    }
}
