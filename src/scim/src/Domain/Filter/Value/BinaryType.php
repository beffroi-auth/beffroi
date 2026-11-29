<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\FilterRefusal;
use Beffroi\Scim\Domain\Filter\Literal;

/**
 * RFC 7643 §2.3.6
 */
final readonly class BinaryType implements ValueKindInterface
{
    public const string NOT_BASE64 = 'A binary value of a filter is written in base64 (RFC 7643 §2.3.6, RFC 4648 §4).';

    public function operand(Literal $literal): Octets
    {
        return Octets::ofBase64(JsonTypes::stringOperand($literal)) ?? throw FilterRefusal::invalid(self::NOT_BASE64);
    }

    /**
     * A value of the record is written by Octets::ofBase64() too, so that what it refuses never reaches a resource.
     */
    public function value(mixed $value): ?Octets
    {
        $string = JsonTypes::string($value);

        return $string === null ? null : Octets::ofBase64($string);
    }
}
