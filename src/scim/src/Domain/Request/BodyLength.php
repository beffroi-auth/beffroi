<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Request;

use Beffroi\Scim\Domain\Error\ProviderFailure;
use Beffroi\Scim\Domain\Error\ScimError;
use Beffroi\Scim\Exception\ScimRefusedException;
use function stream_get_contents;
use function strlen;

/**
 * Section 7, P-5: the bytes of a body read from its stream one past their bound at most, which is enough to refuse a
 * longer one without reading it, RFC 9110 §15.5.14 past the bound.
 */
final readonly class BodyLength
{
    public const int BYTES = 524_288;

    public const int STATUS = 413;

    public const string DETAIL = 'The body of the request is longer than the 524 288 bytes the provider reads.';

    /**
     * @param resource $body
     *
     * @throws ScimRefusedException
     */
    public static function read($body): string
    {
        $bytes = stream_get_contents($body, self::BYTES + 1);
        if ($bytes === false) {
            throw new ScimRefusedException(ProviderFailure::error());
        }
        if (strlen($bytes) > self::BYTES) {
            throw new ScimRefusedException(new ScimError(self::STATUS, null, self::DETAIL));
        }

        return $bytes;
    }
}
