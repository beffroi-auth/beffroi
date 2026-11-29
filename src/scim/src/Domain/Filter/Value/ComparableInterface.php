<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

/**
 * A value of an attribute or of a filter in the form spec/scim.md section 6.7 compares it by.
 */
interface ComparableInterface
{
    /**
     * The form two values are equal by, which an index holds of each value so that it compares what the memory
     * compares (section 6.8).
     */
    public function equalityForm(): string;

    public function equals(ComparableInterface $other): bool;
}
