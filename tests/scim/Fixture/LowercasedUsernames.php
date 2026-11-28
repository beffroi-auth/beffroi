<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use Beffroi\Scim\Domain\Filter\Value\UsernameFormInterface;
use function is_string;
use function mb_strtolower;
use Normalizer;
use function preg_match;

/**
 * A stand-in for the UsernameCaseMapped profile of RFC 8265 §3.3 that the core implements: NFC and lower case, a
 * username with a space or empty refused.
 */
final readonly class LowercasedUsernames implements UsernameFormInterface
{
    public function enforced(string $username): ?string
    {
        $normalized = preg_match('/^\S+$/Du', $username) === 1 ? Normalizer::normalize($username, Normalizer::FORM_C) : false;

        return is_string($normalized) ? mb_strtolower($normalized) : null;
    }
}
