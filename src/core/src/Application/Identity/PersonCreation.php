<?php

declare(strict_types=1);

namespace Beffroi\Core\Application\Identity;

use Beffroi\Core\Domain\Author\AuthorInterface;
use Beffroi\Core\Domain\Event\PersonCreated;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Identity\UserSource;
use Beffroi\Core\Domain\Session\RequestContext;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Exception\InvalidArgumentException;
use Beffroi\Core\Exception\UsernameRefusedException;
use Beffroi\Core\Exception\UsernameUniquenessPendingException;
use Psr\EventDispatcher\EventDispatcherInterface;

/**
 * A person the host or an administrator of the tenant creates, the creation an act of their account that names its
 * author (decisions 0022 and 0066), local, and never with an address a person of a directory or of an upstream provider
 * holds (decision 0063). A
 * directory creates its people through `DirectoryProvisioning`; an upstream provider through `JustInTimeProvisioning`,
 * whose act is `person.provisioned`.
 */
final readonly class PersonCreation
{
    public function __construct(
        private UserProvisioner $provisioner,
        private HeldAddresses $addresses,
        private EventDispatcherInterface $events,
    ) {
    }

    /**
     * @param Subject|null $subject the subject an import brings, drawn when none is given
     *
     * @throws UserAlreadyExistsException
     * @throws UsernameRefusedException
     * @throws UsernameUniquenessPendingException
     * @throws InvalidArgumentException   when an absent address is said verified
     * @throws AddressAlreadyHeldException when a person of a directory or of an upstream provider holds the address
     */
    public function create(
        Tenant $tenant,
        string $username,
        AuthorInterface $author,
        RequestContext $context,
        ?EmailAddress $email = null,
        bool $emailVerified = false,
        ?Subject $subject = null,
    ): User {
        $user = $this->addresses->exclusively($tenant, $email?->value, function () use ($tenant, $username, $email, $emailVerified, $subject): User {
            if ($email !== null && ! $this->addresses->mayHold($tenant, $email, UserSource::local())) {
                throw new AddressAlreadyHeldException();
            }

            return $this->provisioner->create($tenant, $username, $email, $emailVerified, $subject);
        });
        $this->events->dispatch(new PersonCreated($tenant, $user->subject, $user->createdAt, $context, $author));

        return $user;
    }
}
