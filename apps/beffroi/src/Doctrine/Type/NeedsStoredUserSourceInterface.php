<?php

declare(strict_types=1);

namespace App\Doctrine\Type;

use Beffroi\Core\Application\Identity\StoredUserSource;

/**
 * The wiring goes to the class: Doctrine builds its types itself, from a class name, at the first connection.
 */
interface NeedsStoredUserSourceInterface
{
    public static function resolveWith(StoredUserSource $sources): void;
}
