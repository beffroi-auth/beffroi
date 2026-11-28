<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\FilterRefusal;
use Beffroi\Scim\Domain\Filter\Literal;
use Beffroi\Scim\Exception\LogicException;
use Beffroi\Scim\Exception\ScimRefusedException;
use function is_bool;
use function is_string;

/**
 * The JSON type of a value of a filter and of a resource, read and never cast (P-6).
 */
final readonly class JsonTypes
{
    public const string NOT_OF_ITS_TYPE = 'A filter compares an attribute to a value of its JSON type (spec/scim.md section 6.8).';

    /**
     * @throws ScimRefusedException
     */
    public static function stringOperand(Literal $literal): string
    {
        return $literal->asString() ?? throw FilterRefusal::invalid(self::NOT_OF_ITS_TYPE);
    }

    /**
     * @throws ScimRefusedException
     */
    public static function booleanOperand(Literal $literal): bool
    {
        return $literal->asBoolean() ?? throw FilterRefusal::invalid(self::NOT_OF_ITS_TYPE);
    }

    /**
     * @throws LogicException
     */
    public static function string(mixed $value): string
    {
        return is_string($value) ? $value : throw new LogicException('A resource holds a string where its attribute is one.');
    }

    /**
     * @throws LogicException
     */
    public static function boolean(mixed $value): bool
    {
        return is_bool($value) ? $value : throw new LogicException('A resource holds a boolean where its attribute is one.');
    }
}
