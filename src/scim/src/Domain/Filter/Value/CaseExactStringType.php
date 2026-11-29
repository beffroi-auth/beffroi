<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\Literal;

/**
 * A string whose caseExact is true (RFC 7643 §2.2, §3.1), and a reference (§2.3.7), compared by its octets.
 */
final readonly class CaseExactStringType implements SubstringKindInterface, OrderedKindInterface
{
    public function operand(Literal $literal): ExactString
    {
        return new ExactString(JsonTypes::stringOperand($literal));
    }

    public function value(mixed $value): ?ExactString
    {
        $string = JsonTypes::string($value);

        return $string === null ? null : new ExactString($string);
    }
}
