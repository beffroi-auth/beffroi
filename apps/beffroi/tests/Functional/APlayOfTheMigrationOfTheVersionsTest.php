<?php

declare(strict_types=1);

namespace App\Tests\Functional;

use App\Doctrine\TenantProvider;
use App\Doctrine\TenantSynchronizer;
use Beffroi\Core\Domain\Tenant\Tenant;
use Doctrine\DBAL\Connection;
use PHPUnit\Framework\Attributes\Test;
use function dirname;
use const PHP_BINARY;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Process\Process;
use Symfony\Component\Uid\Uuid;

/**
 * The migration taken back before the test and played again after it, each command in a process of its own as a
 * deployment runs it, against the schema of the version that runs.
 */
final class APlayOfTheMigrationOfTheVersionsTest extends KernelTestCase
{
    private const string MIGRATION = 'DoctrineMigrations\\Version20261128140000';

    private const string CREATED_AT = '2026-09-15 10:00:00';

    private ?string $group = null;

    protected function setUp(): void
    {
        $synchronizer = self::getContainer()->get('test.beffroi.tenant_synchronizer');
        static::assertInstanceOf(TenantSynchronizer::class, $synchronizer);
        $synchronizer->synchronize();
        $down = self::console(['doctrine:migrations:execute', self::MIGRATION, '--down']);
        static::assertTrue($down->isSuccessful(), $down->getErrorOutput() . $down->getOutput());
    }

    protected function tearDown(): void
    {
        self::console(['doctrine:migrations:migrate']);
        if ($this->group !== null) {
            self::database()->executeStatement('DELETE FROM beffroi_group WHERE id = ?', [$this->group]);
        }
        parent::tearDown();
    }

    /**
     * RFC 7643 §3.1
     */
    #[Test]
    public function aDryRunLeavesTheVersionThatRunsWritingGroupsAndTheMigrationToBePlayed(): void
    {
        // Given
        $dryRun = self::console(['doctrine:migrations:migrate', '--dry-run']);
        $this->group = Uuid::v7()->toRfc4122();
        self::database()->insert('beffroi_group', [
            'id' => $this->group,
            'tenant_id' => self::tenant()->id->toRfc4122(),
            'name' => $this->group,
            'source' => 'local',
            'created_at' => self::CREATED_AT,
        ]);

        // When
        $migrated = self::console(['doctrine:migrations:migrate']);

        // Then
        static::assertTrue($dryRun->isSuccessful() && $migrated->isSuccessful(), $dryRun->getErrorOutput() . $migrated->getErrorOutput() . $migrated->getOutput());
        static::assertSame(
            ['version' => 1, 'updated_at' => self::CREATED_AT],
            self::database()->fetchAssociative('SELECT version, updated_at FROM beffroi_group WHERE id = ?', [$this->group]),
        );
    }

    /**
     * @param list<string> $arguments
     */
    private static function console(array $arguments): Process
    {
        $console = new Process([PHP_BINARY, 'bin/console', ...$arguments, '--no-interaction'], dirname(__DIR__, 2), ['APP_ENV' => 'test', 'APP_DEBUG' => '0']);
        $console->setTimeout(120);
        $console->run();

        return $console;
    }

    private static function tenant(): Tenant
    {
        $provider = self::getContainer()->get('test.beffroi.tenant_provider');
        static::assertInstanceOf(TenantProvider::class, $provider);

        return $provider->provide();
    }

    private static function database(): Connection
    {
        $connection = self::getContainer()->get('doctrine.dbal.default_connection');
        static::assertInstanceOf(Connection::class, $connection);

        return $connection;
    }
}
