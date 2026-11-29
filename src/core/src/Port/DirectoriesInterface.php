<?php

declare(strict_types=1);

namespace Beffroi\Core\Port;

use Beffroi\Core\Domain\Identity\Directory;
use Beffroi\Core\Domain\Tenant\Tenant;

/**
 * Decision 0063: a directory the environment does not declare does not exist.
 */
interface DirectoriesInterface
{
    /**
     * @return list<Directory>
     */
    public function of(Tenant $tenant): array;

    public function named(Tenant $tenant, string $name): ?Directory;
}
