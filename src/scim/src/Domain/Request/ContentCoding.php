<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Request;

use Beffroi\Scim\Domain\Error\ScimError;
use Beffroi\Scim\Exception\ScimRefusedException;
use function strtolower;
use function trim;

/**
 * Section 6.1 step 4, RFC 9110 §8.4, §12.5.3: a body is read as it is sent, never inflated. No coding, or "identity",
 * read without case, is read; any other answers 415 with the one coding the provider reads.
 */
final readonly class ContentCoding
{
    public const int STATUS = 415;

    public const string DETAIL = 'The body of the request is sent under a content coding the provider does not read.';

    public const string IDENTITY = 'identity';

    /**
     * @param string|null $contentEncoding the Content-Encoding the request carries, null when it carries none
     *
     * @throws ScimRefusedException
     */
    public static function assertIdentity(?string $contentEncoding): void
    {
        $coding = strtolower(trim($contentEncoding ?? '', " \t"));
        if ($coding !== '' && $coding !== self::IDENTITY) {
            throw new ScimRefusedException(new ScimError(self::STATUS, null, self::DETAIL), [
                'Accept-Encoding' => self::IDENTITY,
            ]);
        }
    }
}
