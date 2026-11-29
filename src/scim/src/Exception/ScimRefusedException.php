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
     * @param list<string>          $acts    the "id" of each person the refused request read, each an act of that
     *                                       person once the refusal is answered (spec/scim.md P-11)
     */
    public function __construct(
        public readonly ScimError $error,
        public readonly array $headers = [],
        public readonly array $acts = [],
    ) {
        parent::__construct($error->detail);
    }
}
