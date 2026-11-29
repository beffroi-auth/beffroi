<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

/**
 * RFC 7643 §2.3.2: a boolean has no order (RFC 7644 §3.4.2.2, Table 3).
 */
final readonly class BooleanValue implements ComparableInterface
{
    public function __construct(
        private bool $value,
    ) {
    }

    public function equalityForm(): string
    {
        return $this->value ? 'true' : 'false';
    }

    public function equals(ComparableInterface $other): bool
    {
        return $other instanceof self && $other->value === $this->value;
    }
}
