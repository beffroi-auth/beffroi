<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\Literal;

/**
 * A string whose caseExact is false, the default of RFC 7643 §2.2, compared by the canonical caseless match.
 */
final readonly class CaseInsensitiveStringType implements SubstringKindInterface, OrderedKindInterface, FoldingKindInterface
{
    public function operand(Literal $literal): CaselessString
    {
        return CaselessString::of(JsonTypes::stringOperand($literal));
    }

    public function value(mixed $value): ?CaselessString
    {
        $string = JsonTypes::string($value);

        return $string === null ? null : CaselessString::of($string);
    }
}
