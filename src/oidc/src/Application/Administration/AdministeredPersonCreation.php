<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Administration;

use Beffroi\Core\Domain\Author\AnAdministrator;
use Beffroi\Core\Application\Identity\AddressAlreadyHeldException;
use Beffroi\Core\Application\Identity\PersonCreation;
use Beffroi\Core\Application\Identity\UserAlreadyExistsException;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Session\RequestContext;
use Beffroi\Core\Exception\InvalidArgumentException;
use Beffroi\Core\Exception\UsernameRefusedException;
use Beffroi\Core\Exception\UsernameUniquenessPendingException;
use Beffroi\Oidc\Domain\Administration\ActingAdministrator;

/**
 * A person of the tenant, created by an administrator through the administration API on the use case
 * `beffroi:user:create` calls (decision 0038): the creation is an act of their account that names the administrator.
 */
final readonly class AdministeredPersonCreation
{
    public function __construct(
        private PersonCreation $creation,
    ) {
    }

    /**
     * @throws UserAlreadyExistsException
     * @throws UsernameRefusedException
     * @throws UsernameUniquenessPendingException
     * @throws InvalidArgumentException   when an absent address is said verified
     * @throws AddressAlreadyHeldException when a person of a directory or of an upstream provider holds the address
     */
    public function create(
        ActingAdministrator $administrator,
        string $username,
        RequestContext $context,
        ?EmailAddress $email = null,
        bool $emailVerified = false,
    ): User {
        return $this->creation->create(
            $administrator->tenant,
            $username,
            new AnAdministrator($administrator->user->subject),
            $context,
            $email,
            $emailVerified,
        );
    }
}
