<?php

declare(strict_types=1);

namespace App\Credential;

use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Notification\ReplacedChannel;
use Beffroi\Core\Exception\RuntimeException;
use Beffroi\Core\Port\ChannelChangeWindowInterface;
use DateTimeImmutable;
use function hash_hmac;
use SensitiveParameter;
use function sprintf;
use Symfony\Component\Lock\Exception\ExceptionInterface as LockException;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\StorageInterface;
use function time;

/**
 * Decision 0049: fixed windows of two changes, counted by tenant, by person and by channel for the channels she holds,
 * and by the value replaced as well for the channel a change replaced, on the store of the limits of the attempts and
 * under the lock every process of a deployment takes. The second change of a window is told at its end, and no third
 * one is queued: a stolen token flipping an address costs two notices a window to each audience, whatever the number of
 * its writes. Its figures are the provider's, which no configuration reaches.
 */
final readonly class RateLimitedChannelChangeWindow implements ChannelChangeWindowInterface
{
    public const string LIMITER = 'beffroi_channel_change_notices';

    public const int LIMIT = 2;

    public const string INTERVAL = '1 hour';

    /**
     * What a replaced value is hashed behind, so that the secret of the kernel keys nothing else here under the same
     * input.
     */
    private const string HASHED_AS = 'beffroi channel change window|';

    private RateLimiterFactory $windows;

    /**
     * @param string $secret keys the hash a replaced value is counted under, which the store then never holds in clear
     */
    public function __construct(
        StorageInterface $storage,
        LockFactory $locks,
        #[SensitiveParameter]
        private string $secret,
    ) {
        $this->windows = new RateLimiterFactory(
            [
                'id' => self::LIMITER,
                'policy' => 'fixed_window',
                'limit' => self::LIMIT,
                'interval' => self::INTERVAL,
            ],
            $storage,
            $locks,
        );
    }

    public function toldAt(User $user, string $claim, DateTimeImmutable $now): ?DateTimeImmutable
    {
        return $this->counted(self::channel($user, $claim), $now);
    }

    public function toldToTheReplacedAt(User $user, ReplacedChannel $replaced, DateTimeImmutable $now): ?DateTimeImmutable
    {
        return $this->counted(
            sprintf('%s|%s', self::channel($user, $replaced->claim), hash_hmac('sha256', self::HASHED_AS . $replaced->value, $this->secret)),
            $now,
        );
    }

    /**
     * @throws RuntimeException when the lock the count is taken under fails
     */
    private function counted(string $key, DateTimeImmutable $now): ?DateTimeImmutable
    {
        try {
            $change = $this->windows->create($key)->consume();
        } catch (LockException $failure) {
            throw new RuntimeException('The window of the changes of a channel cannot be counted.', 0, $failure);
        }
        if (! $change->isAccepted()) {
            return null;
        }
        if ($change->getRemainingTokens() === ($change->getLimit() - 1)) {
            return $now;
        }

        // The limiter keeps the time of the system, not the clock of the provider: what is carried over is the wait.
        return $now->modify(sprintf('+%d seconds', $change->getRetryAfter()->getTimestamp() - time()));
    }

    private static function channel(User $user, string $claim): string
    {
        return sprintf('%s|%s|%s', $user->tenant->id->toRfc4122(), $user->id->toRfc4122(), $claim);
    }
}
