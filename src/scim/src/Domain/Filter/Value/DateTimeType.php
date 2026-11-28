<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\FilterRefusal;
use Beffroi\Scim\Domain\Filter\Literal;
use Beffroi\Scim\Exception\LogicException;

/**
 * RFC 7643 §2.3.5, compared in time (RFC 7644 §3.4.2.2, Table 3).
 */
final readonly class DateTimeType implements OrderedKindInterface
{
    public const string NOT_A_DATE_TIME = 'A dateTime of a filter is an xsd:dateTime with an offset to UTC and a year of four digits (RFC 7643 §2.3.5, spec/scim.md section 6.7).';

    public function operand(Literal $literal): Instant
    {
        return Instant::parse(JsonTypes::stringOperand($literal)) ?? throw FilterRefusal::invalid(self::NOT_A_DATE_TIME);
    }

    public function value(mixed $value): Instant
    {
        return Instant::parse(JsonTypes::string($value)) ?? throw new LogicException('A resource holds a dateTime the provider did not write.');
    }
}
