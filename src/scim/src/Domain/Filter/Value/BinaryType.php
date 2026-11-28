<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\FilterRefusal;
use Beffroi\Scim\Domain\Filter\Literal;
use Beffroi\Scim\Exception\LogicException;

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

    public function value(mixed $value): Octets
    {
        return Octets::ofBase64(JsonTypes::string($value)) ?? throw new LogicException('A resource holds a binary value that is not base64.');
    }
}
