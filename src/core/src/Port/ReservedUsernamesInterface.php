<?php

declare(strict_types=1);

namespace Beffroi\Core\Port;

use Beffroi\Core\Domain\Tenant\Tenant;

/**
 * RFC 8265 §3.3.4, decision 0065: a username nobody is given though no lookup finds anybody under it, the one the
 * persons of a pair the profile joins share until they are told apart.
 */
interface ReservedUsernamesInterface
{
    public function isReserved(Tenant $tenant, string $username): bool;
}
