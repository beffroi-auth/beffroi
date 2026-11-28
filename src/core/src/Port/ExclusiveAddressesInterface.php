<?php

declare(strict_types=1);

namespace Beffroi\Core\Port;

use Beffroi\Core\Domain\Tenant\Tenant;
use Closure;

/**
 * spec/scim.md P-14: what writes an address runs alone among every process of the deployment, for that address of the
 * tenant in every spelling a lookup by address finds.
 */
interface ExclusiveAddressesInterface
{
    /**
     * Waits until no section of the same address runs, then runs this one; a unit of writes opened inside it ends
     * before it does.
     *
     * @template T
     *
     * @param Closure(): T $section
     *
     * @param-immediately-invoked-callable $section
     *
     * @return T
     */
    public function exclusivelyFor(Tenant $tenant, string $address, Closure $section): mixed;
}
