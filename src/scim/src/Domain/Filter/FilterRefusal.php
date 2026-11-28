<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Error\ScimError;
use Beffroi\Scim\Domain\Error\ScimType;
use Beffroi\Scim\Exception\ScimRefusedException;

/**
 * RFC 7644 §3.4.2.2, §3.12: a filter refused answers 400, its detail the rule and never what the filter carried
 * (P-19).
 */
final readonly class FilterRefusal
{
    public const int STATUS = 400;

    public static function invalid(string $rule): ScimRefusedException
    {
        return new ScimRefusedException(new ScimError(self::STATUS, ScimType::InvalidFilter, $rule));
    }

    public static function tooMany(string $rule): ScimRefusedException
    {
        return new ScimRefusedException(new ScimError(self::STATUS, ScimType::TooMany, $rule));
    }
}
