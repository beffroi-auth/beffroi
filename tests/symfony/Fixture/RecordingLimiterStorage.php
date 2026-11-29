<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Fixture;

use function implode;
use function serialize;
use Symfony\Component\RateLimiter\LimiterStateInterface;
use Symfony\Component\RateLimiter\Storage\StorageInterface;

/**
 * Keeps each state a limiter saves as a store of the cache writes it, and gives none back.
 */
final class RecordingLimiterStorage implements StorageInterface
{
    /**
     * @var list<string>
     */
    private array $saved = [];

    public function save(LimiterStateInterface $limiterState): void
    {
        $this->saved[] = serialize($limiterState);
    }

    public function fetch(string $limiterStateId): ?LimiterStateInterface
    {
        return null;
    }

    public function delete(string $limiterStateId): void
    {
    }

    public function written(): string
    {
        return implode("\n", $this->saved);
    }
}
