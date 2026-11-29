<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use Beffroi\Scim\Domain\Error\ScimError;
use Beffroi\Scim\Exception\ScimRefusedException;
use Closure;
use PHPUnit\Framework\Assert;

/**
 * The refusal of a call, or the error it answers, for a test that reads its status, its keyword or its headers.
 */
final class Refusals
{
    /**
     * @param Closure(): mixed $call
     */
    public static function of(Closure $call): ScimError
    {
        return self::refusal($call)->error;
    }

    /**
     * @param Closure(): mixed $call
     */
    public static function refusal(Closure $call): ScimRefusedException
    {
        try {
            $call();
        } catch (ScimRefusedException $refusal) {
            return $refusal;
        }

        Assert::fail('The call was not refused.');
    }
}
