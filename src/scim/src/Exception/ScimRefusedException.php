<?php

declare(strict_types=1);

namespace Beffroi\Scim\Exception;

use Beffroi\Scim\Domain\Error\ScimError;
use RuntimeException;

/**
 * A request the module refuses, with the error it answers.
 */
final class ScimRefusedException extends RuntimeException implements ExceptionInterface
{
    /**
     * @param array<string, string> $headers what the answer carries beside the error, an Accept-Encoding of RFC 9110
     *                                       §12.5.3 for instance
     */
    public function __construct(
        public readonly ScimError $error,
        public readonly array $headers = [],
    ) {
        parent::__construct($error->detail);
    }
}
