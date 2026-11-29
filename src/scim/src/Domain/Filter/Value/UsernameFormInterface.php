<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

/**
 * RFC 8265 §3.3, which RFC 7644 §5 requires of a userName, decision 0065: the form two usernames are compared by.
 */
interface UsernameFormInterface
{
    /**
     * @return string|null null for a username the profile refuses
     */
    public function enforced(string $username): ?string;
}
