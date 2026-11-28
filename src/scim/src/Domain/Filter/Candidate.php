<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

/**
 * A resource of a directory opened for a filter evaluated in memory: its "id" (P-3) and its representation, as a read
 * answers it, the password left out (P-8).
 */
final readonly class Candidate
{
    /**
     * @param array<array-key, mixed> $representation
     */
    public function __construct(
        public string $id,
        public array $representation,
    ) {
    }
}
