<?php

declare(strict_types=1);

namespace App\Lock;

use App\Doctrine\PersonalData\BlindIndexedColumns;
use App\Doctrine\PersonalData\TenantBlindIndexes;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Port\ExclusiveAddressesInterface;
use Beffroi\Core\Port\ExclusiveSectionsInterface;
use Closure;
use function sprintf;

/**
 * spec/scim.md P-14: under the blind index of the address, the one every lookup by address reads, so that two spellings
 * those lookups find alike wait for each other, and no address is written in clear in the name of a lock.
 */
final readonly class LockedAddresses implements ExclusiveAddressesInterface
{
    public function __construct(
        private ExclusiveSectionsInterface $sections,
        private TenantBlindIndexes $indexes,
    ) {
    }

    public function exclusivelyFor(Tenant $tenant, string $address, Closure $section): mixed
    {
        $index = $this->indexes->of(BlindIndexedColumns::of(User::class, 'email'))->of($address);

        return $this->sections->exclusively(sprintf('beffroi.address.%s.%s', $tenant->id->toRfc4122(), $index), $section);
    }
}
