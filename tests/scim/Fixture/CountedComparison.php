<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use Beffroi\Scim\Domain\Filter\Value\ComparableInterface;

/**
 * A value of CountedColours, which counts the comparisons made to it.
 */
final readonly class CountedComparison implements ComparableInterface
{
    public function __construct(
        private ComparableInterface $value,
        private CountedColours $palette,
    ) {
    }

    public function equalityForm(): string
    {
        return $this->value->equalityForm();
    }

    public function equals(ComparableInterface $other): bool
    {
        ++$this->palette->comparisons;

        return $other instanceof self ? $this->value->equals($other->value) : $this->value->equals($other);
    }
}
