<?php

declare(strict_types=1);

namespace App\Tests\Functional;

use App\Doctor\ParkedVersionRaises;
use App\Message\RaiseTheVersionsOfPersons;
use App\Messenger\MessengerContract;
use App\Messenger\SealedBodySerializer;
use Doctrine\DBAL\Connection;
use function json_encode;
use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\Messenger\Bridge\Doctrine\Transport\Connection as QueueConnection;
use Symfony\Component\Messenger\Bridge\Doctrine\Transport\DoctrineTransport;
use Symfony\Component\Messenger\Transport\Serialization\PhpSerializer;

/**
 * P-14 of the SCIM module, on the failure transport of a deployment, a queue of the database read by its headers.
 */
final class ParkedVersionRaisesOnTheDatabaseTest extends KernelTestCase
{
    protected function tearDown(): void
    {
        self::database()->executeStatement('DELETE FROM ' . MessengerContract::FAILURE_TABLE . " WHERE queue_name = ? AND body = 'sealed'", [MessengerContract::FAILURE_TRANSPORT]);
        parent::tearDown();
    }

    #[Test]
    public function aRaiseParkedInTheDatabaseIsCountedWithoutItsBodyOpened(): void
    {
        // Given
        self::database()->insert(MessengerContract::FAILURE_TABLE, [
            'body' => 'sealed',
            'headers' => json_encode([SealedBodySerializer::TYPE_HEADER => RaiseTheVersionsOfPersons::class], JSON_THROW_ON_ERROR),
            'queue_name' => MessengerContract::FAILURE_TRANSPORT,
            'created_at' => '2026-11-28 10:00:00',
            'available_at' => '2026-11-28 10:00:00',
        ]);
        $failed = new DoctrineTransport(
            new QueueConnection(['table_name' => MessengerContract::FAILURE_TABLE, 'queue_name' => MessengerContract::FAILURE_TRANSPORT, 'auto_setup' => false], self::database()),
            new PhpSerializer(),
        );

        // When
        $finding = new ParkedVersionRaises(new ServiceLocator([MessengerContract::FAILURE_TRANSPORT => static fn (): DoctrineTransport => $failed]), self::database())->finding();

        // Then
        static::assertSame(
            [false, '1 message(s) raising versions ran out of their attempts and wait in the failure transport.'],
            [$finding->green, $finding->lines[0]],
        );
    }

    private static function database(): Connection
    {
        $connection = self::getContainer()->get('doctrine.dbal.default_connection');
        static::assertInstanceOf(Connection::class, $connection);

        return $connection;
    }
}
