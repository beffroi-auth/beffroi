<?php

declare(strict_types=1);

namespace App\Tests\Functional\Versions;

use App\Message\RaiseTheVersionsOfGroups;
use App\Message\RaiseTheVersionsOfPersons;
use App\Message\VersionRaise;
use App\MessageHandler\RaiseTheVersionsOfGroupsHandler;
use App\MessageHandler\RaiseTheVersionsOfPersonsHandler;
use App\Messenger\MessengerContract;
use App\Messenger\QueuedVersionRaises;
use Doctrine\DBAL\Connection;
use function is_numeric;
use Psr\Container\ContainerInterface;
use RuntimeException;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\Messenger\Bridge\Doctrine\Transport\Connection as QueueConnection;
use Symfony\Component\Messenger\Bridge\Doctrine\Transport\DoctrineTransport;
use Symfony\Component\Messenger\MessageBus;
use Symfony\Component\Messenger\Middleware\SendMessageMiddleware;
use Symfony\Component\Messenger\Transport\Sender\SendersLocator;
use Symfony\Component\Messenger\Transport\Serialization\PhpSerializer;

/**
 * A queue of the database, as the transport of the raises is, which the suite fills and drains on a connection of its
 * own. Its bodies are PHP's serialisation and not the sealing of the provider, which asks for a key of the messages the
 * suite draws for no tenant.
 */
final readonly class DatabaseLane
{
    public const string QUEUE = 'version_raises_of_the_suite';

    public static function raises(Connection $connection): QueuedVersionRaises
    {
        $transport = self::transport($connection);

        return new QueuedVersionRaises(new MessageBus([
            new SendMessageMiddleware(new SendersLocator(
                [VersionRaise::class => ['lane']],
                new ServiceLocator(['lane' => static fn (): DoctrineTransport => $transport]),
            )),
        ]));
    }

    /**
     * @return int the messages it handled
     */
    public static function drain(Connection $connection, ContainerInterface $container): int
    {
        $persons = $container->get(RaiseTheVersionsOfPersonsHandler::class);
        $groups = $container->get(RaiseTheVersionsOfGroupsHandler::class);
        if (! $persons instanceof RaiseTheVersionsOfPersonsHandler || ! $groups instanceof RaiseTheVersionsOfGroupsHandler) {
            throw new RuntimeException('The kernel of the suite does not name the handlers of the raises.');
        }
        $transport = self::transport($connection);
        $handled = 0;
        do {
            $envelopes = [...$transport->get()];
            foreach ($envelopes as $envelope) {
                $message = $envelope->getMessage();
                match (true) {
                    $message instanceof RaiseTheVersionsOfPersons => $persons($message),
                    $message instanceof RaiseTheVersionsOfGroups => $groups($message),
                    default => throw new RuntimeException('The queue of the raises holds another message.'),
                };
                $transport->ack($envelope);
                ++$handled;
            }
        } while ($envelopes !== []);

        return $handled;
    }

    public static function waiting(Connection $connection): int
    {
        $waiting = $connection->fetchOne('SELECT COUNT(*) FROM ' . MessengerContract::FAILURE_TABLE . ' WHERE queue_name = ?', [self::QUEUE]);

        return is_numeric($waiting) ? (int) $waiting : 0;
    }

    public static function forget(Connection $connection): void
    {
        $connection->executeStatement('DELETE FROM ' . MessengerContract::FAILURE_TABLE . ' WHERE queue_name = ?', [self::QUEUE]);
    }

    private static function transport(Connection $connection): DoctrineTransport
    {
        return new DoctrineTransport(
            new QueueConnection(['table_name' => MessengerContract::FAILURE_TABLE, 'queue_name' => self::QUEUE, 'auto_setup' => false], $connection),
            new PhpSerializer(),
        );
    }
}
