<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\Literal;

/**
 * The value of an address of a person (RFC 7643 §4.1.2), compared as decision 0065 compares one.
 */
final readonly class AddressType implements SubstringKindInterface, OrderedKindInterface, FoldingKindInterface
{
    public function operand(Literal $literal): Address
    {
        return Address::of(JsonTypes::stringOperand($literal));
    }

    public function value(mixed $value): ?Address
    {
        $string = JsonTypes::string($value);

        return $string === null ? null : Address::of($string);
    }
}
