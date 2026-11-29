<?php

declare(strict_types=1);

namespace App\Doctor;

use function array_map;
use App\Message\RaiseTheVersionsOfGroups;
use App\Message\RaiseTheVersionsOfPersons;
use App\Message\VersionRaise;
use App\Messenger\MessengerContract;
use Beffroi\Core\Exception\ExceptionTrail;
use Doctrine\DBAL\Connection;
use function implode;
use function is_numeric;
use function sprintf;
use function strrchr;
use function substr;
use Symfony\Component\Messenger\Bridge\Doctrine\Transport\DoctrineTransport;
use Symfony\Component\Messenger\Transport\Receiver\ListableReceiverInterface;
use Symfony\Contracts\Service\ServiceProviderInterface;
use Throwable;

/**
 * P-14 of the SCIM module: a raise of a version that ran out of its attempts waits in the failure transport, and the
 * version of a person or a group stays behind a change of membership until it is retried from there. On the database
 * it is counted by the class its headers carry in the clear, so that no body is opened.
 */
final readonly class ParkedVersionRaises implements CheckInterface
{
    public const string ABOUT = 'The raises of a version waiting in the failure transport';

    public const string WHAT_IT_COSTS = 'What it costs: the version of each person or group they name, and its last change, stay behind a change of its memberships, so that a directory holding its tag is told nothing changed (RFC 7644 §3.14).';

    public const string WHAT_TO_DO = 'What makes it green: what failed mended, then "bin/console messenger:failed:retry" on them; a raise made twice is a version a weak tag tolerates (RFC 9110 §8.8.1).';

    private const array RAISES = [RaiseTheVersionsOfPersons::class, RaiseTheVersionsOfGroups::class];

    /**
     * @param ServiceProviderInterface<object> $receivers the receivers of Messenger, by the name of their transport
     */
    public function __construct(
        private ServiceProviderInterface $receivers,
        private Connection $database,
    ) {
    }

    public function finding(): Finding
    {
        try {
            $parked = $this->parked();
        } catch (Throwable $exception) {
            return Finding::red(self::ABOUT, [sprintf('The failure transport cannot be read: %s', ExceptionTrail::of($exception)), self::WHAT_IT_COSTS]);
        }
        if ($parked === 0) {
            return Finding::green(self::ABOUT, 'No raise of a version waits in the failure transport.');
        }

        return Finding::red(self::ABOUT, [
            sprintf('%d message(s) raising versions ran out of their attempts and wait in the failure transport.', $parked),
            self::WHAT_IT_COSTS,
            self::WHAT_TO_DO,
        ]);
    }

    private function parked(): int
    {
        $failed = $this->receivers->get(MessengerContract::FAILURE_TRANSPORT);
        if ($failed instanceof DoctrineTransport) {
            $raises = array_map(static fn (string $class): string => '%' . substr((string) strrchr($class, '\\'), 1) . '%', self::RAISES);
            $count = $this->database->fetchOne(
                sprintf(
                    'SELECT COUNT(*) FROM %s WHERE queue_name = ? AND (%s)',
                    MessengerContract::FAILURE_TABLE,
                    implode(' OR ', array_map(static fn (): string => 'headers LIKE ?', $raises)),
                ),
                [MessengerContract::FAILURE_TRANSPORT, ...$raises],
            );

            return is_numeric($count) ? (int) $count : 0;
        }
        if (! $failed instanceof ListableReceiverInterface) {
            return 0;
        }
        $parked = 0;
        foreach ($failed->all() as $envelope) {
            if ($envelope->getMessage() instanceof VersionRaise) {
                ++$parked;
            }
        }

        return $parked;
    }
}
