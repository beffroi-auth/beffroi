<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Fixture;

use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Port\ReservedUsernamesInterface;
use function in_array;

final readonly class ReservedUsernamesOfARecord implements ReservedUsernamesInterface
{
    /**
     * @param list<string> $usernames
     */
    public function __construct(
        private array $usernames = [],
    ) {
    }

    public function isReserved(Tenant $tenant, string $username): bool
    {
        return in_array($username, $this->usernames, true);
    }
}
