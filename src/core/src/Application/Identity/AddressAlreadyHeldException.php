<?php

declare(strict_types=1);

namespace Beffroi\Core\Application\Identity;

use Beffroi\Core\Exception\ExceptionInterface;
use RuntimeException;

/**
 * Decision 0063: names neither the address nor who holds it, which a log would keep.
 */
final class AddressAlreadyHeldException extends RuntimeException implements ExceptionInterface
{
    public function __construct()
    {
        parent::__construct('A person a directory or an upstream provider created holds this address, which no other person of the tenant holds.');
    }
}
