<?php

declare(strict_types=1);

namespace Beffroi\Core\Application\Identity;

/**
 * What the directory is answered with, spec/scim.md P-2: that a name is taken, never who takes it.
 */
enum DirectoryProvisioningRefusalReason: string
{
    case UsernameHeld = 'username_held';

    case AddressHeld = 'address_held';

    case DrawnSubjectTaken = 'drawn_subject_taken';
}
