<?php

declare(strict_types=1);

namespace Beffroi\Core\Application\Identity;

use Beffroi\Core\Exception\ExceptionInterface;
use RuntimeException;

/**
 * Decision 0063: one message whatever the reason, the username and the address being personal data a log would keep.
 */
final class DirectoryProvisioningRefusedException extends RuntimeException implements ExceptionInterface
{
    public function __construct(
        public readonly DirectoryProvisioningRefusalReason $reason,
    ) {
        parent::__construct('The person a directory pushed is not one this provider creates.');
    }
}
