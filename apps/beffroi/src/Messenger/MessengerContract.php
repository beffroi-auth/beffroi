<?php

declare(strict_types=1);

namespace App\Messenger;

use App\Configuration\SecretFile;
use App\Message\Command;
use App\Message\Event;
use App\Message\Notification;
use App\Message\Query;
use App\Message\SyncMessage;
use App\Message\VersionRaise;
use Beffroi\Core\Domain\Event\DomainEventInterface;

/**
 * The Messenger configuration the provider prepends: buses, middleware, transports and routing.
 */
final readonly class MessengerContract
{
    public const string DEFAULT_DSN = 'doctrine://default?queue_name=' . LaneDsn::PLACEHOLDER;

    public const string DSN_ENVIRONMENT_VARIABLE = 'BEFFROI_MESSENGER_DSN';

    /**
     * Always the database: a failure transport on the broker that failed is one nobody reads.
     */
    public const string FAILURE_DSN = 'doctrine://default?table_name=' . self::FAILURE_TABLE . '&queue_name=' . self::FAILURE_TRANSPORT;

    public const string FAILURE_TABLE = 'messenger_messages';

    /**
     * The transport of the raises of a version, a queue of the database whatever the lanes are, so that a raise is a row
     * of the transaction of the write that asks for it (VersionRaise).
     */
    public const string VERSION_RAISES = 'version_raises';

    public const string VERSION_RAISES_DSN = 'doctrine://default?table_name=' . self::FAILURE_TABLE . '&queue_name=' . self::VERSION_RAISES;

    /**
     * The schedule of the notices of decision 0049: a minute, then twice as long each time, an hour at most, thirty-one
     * attempts over twenty-five hours, which rides out an outage of the database a lane would not wait for.
     *
     * @var array{max_retries: int, delay: int, multiplier: int, max_delay: int} milliseconds
     */
    public const array VERSION_RAISES_RETRIES = ['max_retries' => 30, 'delay' => 60_000, 'multiplier' => 2, 'max_delay' => 3_600_000];

    /**
     * The table of the queues is created by a migration, as the owner of the tables: a transport that created it at its
     * first message would do so as the role of the processes, which holds no CREATE (decision 0060).
     *
     * @var array<string, bool>
     */
    public const array TRANSPORT_OPTIONS = ['auto_setup' => false];

    public const string DEFAULT_BUS = 'command.bus';

    public const string FAILURE_TRANSPORT = 'failed';

    public const string SERIALIZER = 'beffroi.messenger.serializer';

    /**
     * Services of the provider, not DoctrineBundle's `doctrine_ping_connection` and `doctrine_close_connection`:
     * up to 3.3.4, DoctrineBundle wires the classes symfony/doctrine-bridge 8.2 deprecates.
     */
    public const string PING_CONNECTION = 'beffroi.messenger.ping_connection';

    public const string CLOSE_CONNECTION = 'beffroi.messenger.close_connection';

    /**
     * @var list<string>
     */
    public const array LANES = ['async_priority_high', 'async_priority_medium', 'async_priority_low', 'async_notifications'];

    /**
     * `dispatch_after_current_bus` is left out: the default middleware adds it, and naming it again runs it twice.
     *
     * @var list<string>
     */
    public const array COMMAND_MIDDLEWARE = [
        'router_context',
        self::PING_CONNECTION,
        self::CLOSE_CONNECTION,
        'doctrine_transaction',
    ];

    /**
     * Messenger sends a message to every transport its class, parents and interfaces are routed to: a class carrying
     * two markers is sent twice.
     *
     * @return array<class-string, string>
     */
    public static function routing(): array
    {
        return [
            Command::class => 'async_priority_medium',
            VersionRaise::class => self::VERSION_RAISES,
            Event::class => 'async_priority_low',
            DomainEventInterface::class => 'async_priority_low',
            Notification::class => 'async_notifications',
            Query::class => 'sync',
            SyncMessage::class => 'sync',
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function configuration(): array
    {
        $transports = ['sync' => 'sync://'];
        foreach (self::LANES as $lane) {
            $transports[$lane] = [
                'dsn' => LaneDsn::of($lane, SecretFile::PREFIX . ':' . self::DSN_ENVIRONMENT_VARIABLE),
                'options' => self::TRANSPORT_OPTIONS,
                // The retirement of a signing key reads the same policy for how long a logout token travels.
                'retry_strategy' => $lane === 'async_notifications'
                    ? ['service' => NotificationRetryPolicy::class]
                    : ['max_retries' => 4, 'delay' => 1000, 'max_delay' => 30_000, 'multiplier' => 4],
            ];
        }
        $transports[self::VERSION_RAISES] = [
            'dsn' => self::VERSION_RAISES_DSN,
            'options' => self::TRANSPORT_OPTIONS,
            'retry_strategy' => self::VERSION_RAISES_RETRIES,
        ];
        $transports[self::FAILURE_TRANSPORT] = ['dsn' => self::FAILURE_DSN, 'options' => self::TRANSPORT_OPTIONS];

        return [
            'default_bus' => self::DEFAULT_BUS,
            'failure_transport' => self::FAILURE_TRANSPORT,
            'serializer' => [
                'default_serializer' => self::SERIALIZER,
            ],
            'transports' => $transports,
            'routing' => self::routing(),
            'buses' => [
                'query.bus' => null,
                'command.bus' => [
                    'middleware' => self::COMMAND_MIDDLEWARE,
                ],
                'event.bus' => [
                    'default_middleware' => 'allow_no_handlers',
                ],
            ],
        ];
    }
}
