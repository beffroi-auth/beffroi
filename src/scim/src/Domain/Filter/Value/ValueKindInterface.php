<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\Literal;
use Beffroi\Scim\Exception\ScimRefusedException;

/**
 * How the values of an attribute compare (spec/scim.md section 6.7), by the type and the characteristics of the
 * attribute. The value of a filter and the values of a resource are read by the same kind, so that they compare.
 */
interface ValueKindInterface
{
    /**
     * @return ComparableInterface|null null when the literal names no value the attribute can hold
     *
     * @throws ScimRefusedException invalidFilter when the literal is not of the type of the attribute (section 6.8)
     */
    public function operand(Literal $literal): ?ComparableInterface;

    /**
     * @return ComparableInterface|null null when the resource holds a value the attribute cannot hold, which matches
     *                                  nothing, as an unassigned one (section 6.7)
     */
    public function value(mixed $value): ?ComparableInterface;
}
