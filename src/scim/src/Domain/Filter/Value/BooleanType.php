<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\Literal;

/**
 * RFC 7643 §2.3.2
 */
final readonly class BooleanType implements ValueKindInterface
{
    public function operand(Literal $literal): BooleanValue
    {
        return new BooleanValue(JsonTypes::booleanOperand($literal));
    }

    public function value(mixed $value): ?BooleanValue
    {
        $boolean = JsonTypes::boolean($value);

        return $boolean === null ? null : new BooleanValue($boolean);
    }
}
