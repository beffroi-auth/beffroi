<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Fixture;

use Symfony\Component\Messenger\Stamp\StampInterface;

/**
 * A stamp that reads back with its property unset, as one whose class changed between the version that wrote it and
 * the version that reads it.
 */
final readonly class ReadsBackIncomplete implements StampInterface
{
    public function __construct(
        public string $carried,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function __serialize(): array
    {
        return [];
    }
}
