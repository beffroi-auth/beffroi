<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Core\Domain\Precis\UsernameCaseMapped;
use Beffroi\Core\Exception\UsernameRefusedException;

/**
 * RFC 8265 §3.3, decision 0065: the UsernameCaseMapped profile of the core, which refuses what no username can be.
 */
final readonly class PrecisUsernames implements UsernameFormInterface
{
    public function enforced(string $username): ?string
    {
        try {
            return UsernameCaseMapped::enforce($username);
        } catch (UsernameRefusedException) {
            return null;
        }
    }
}
