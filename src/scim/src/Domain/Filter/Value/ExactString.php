<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Exception\LogicException;
use function str_contains;
use function str_ends_with;
use function str_starts_with;
use function strcmp;

/**
 * A string compared by its octets: a case exact string or reference as written (RFC 7643 §2.2, §2.3.7), or a
 * username in the form PRECIS enforces.
 */
final readonly class ExactString implements SubstringInterface, OrderedInterface
{
    public function __construct(
        private string $value,
    ) {
    }

    public function equalityForm(): string
    {
        return $this->value;
    }

    public function equals(ComparableInterface $other): bool
    {
        return $other instanceof self && $other->value === $this->value;
    }

    public function contains(ComparableInterface $other): bool
    {
        return $other instanceof self && str_contains($this->value, $other->value);
    }

    public function startsWith(ComparableInterface $other): bool
    {
        return $other instanceof self && str_starts_with($this->value, $other->value);
    }

    public function endsWith(ComparableInterface $other): bool
    {
        return $other instanceof self && str_ends_with($this->value, $other->value);
    }

    public function compareTo(ComparableInterface $other): int
    {
        if (! $other instanceof self) {
            throw new LogicException('A string is ordered beside another string only.');
        }

        return strcmp($this->value, $other->value);
    }
}
