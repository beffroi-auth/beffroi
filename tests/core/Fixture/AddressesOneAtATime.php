<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Fixture;

use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Port\ExclusiveAddressesInterface;
use Closure;

/**
 * One process: a section runs as it comes, and the address of each one entered is kept, with the units of writes that
 * ran inside it.
 */
final class AddressesOneAtATime implements ExclusiveAddressesInterface
{
    /**
     * @var list<string>
     */
    public private(set) array $entered = [];

    /**
     * @var list<int> by section, in the order they were entered
     */
    public private(set) array $unitsWithin = [];

    public function __construct(
        private readonly WritesAsTheyCome $writes = new WritesAsTheyCome(),
    ) {
    }

    public function exclusivelyFor(Tenant $tenant, string $address, Closure $section): mixed
    {
        $this->entered[] = $address;
        $before = $this->writes->units;
        try {
            return $section();
        } finally {
            $this->unitsWithin[] = $this->writes->units - $before;
        }
    }
}
