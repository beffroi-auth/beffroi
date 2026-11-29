<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use function fopen;
use function fwrite;
use PHPUnit\Framework\Assert;
use function rewind;
use function strlen;

/**
 * The stream of a body, as the application hands it to the module, nothing of it read yet.
 */
final class Bodies
{
    /**
     * @return resource
     */
    public static function of(string $bytes)
    {
        $body = fopen('php://memory', 'r+');
        if ($body === false || fwrite($body, $bytes) !== strlen($bytes) || ! rewind($body)) {
            Assert::fail('The stream of the body was not written.');
        }

        return $body;
    }
}
