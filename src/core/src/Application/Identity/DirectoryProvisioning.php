<?php

declare(strict_types=1);

namespace Beffroi\Core\Application\Identity;

use Beffroi\Core\Domain\Event\PersonCreated;
use Beffroi\Core\Domain\Identity\Address;
use Beffroi\Core\Domain\Identity\Directory;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\Profile;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Identity\UserSource;
use Beffroi\Core\Domain\Session\RequestContext;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Exception\InvalidArgumentException;
use Beffroi\Core\Exception\UsernameRefusedException;
use Beffroi\Core\Exception\UsernameUniquenessPendingException;
use Beffroi\Core\Port\AtomicWritesInterface;
use Beffroi\Core\Port\ClaimsInterface;
use Beffroi\Core\Port\UserRepositoryInterface;
use Beffroi\Core\Port\UuidGeneratorInterface;
use DateTimeImmutable;
use Psr\Clock\ClockInterface;
use Psr\EventDispatcher\EventDispatcherInterface;

/**
 * Decision 0063, spec/scim.md P-2, P-4, P-10, P-14
 *
 * A person a directory creates, the directory their source and the author of the act (decision 0066): a username or an
 * address another person holds is a conflict and never a takeover, the address is verified only inside the domains of
 * the directory, the phone number never, and the `sub` is drawn opaque.
 */
final readonly class DirectoryProvisioning
{
    public function __construct(
        private UserRepositoryInterface $users,
        private UserProvisioner $provisioner,
        private HeldAddresses $addresses,
        private ClaimsInterface $claims,
        private AtomicWritesInterface $writes,
        private UuidGeneratorInterface $uuids,
        private EventDispatcherInterface $events,
        private ClockInterface $clock,
    ) {
    }

    /**
     * @param array<string, string> $claims by the names of OIDC Core §5.1
     *
     * @throws DirectoryProvisioningRefusedException when another person holds the username or the address
     * @throws UsernameRefusedException when the username is one RFC 8265 §3.3 refuses
     * @throws UsernameUniquenessPendingException when the usernames of the tenant are not all compared by their enforced form yet
     * @throws InvalidArgumentException when a claim is said in a form the profile refuses, or the number is not plain text
     */
    public function create(
        Tenant $tenant,
        Directory $directory,
        string $username,
        ?EmailAddress $email,
        array $claims,
        RequestContext $context,
        ?string $phoneNumber = null,
        ?Address $address = null,
    ): User {
        $source = $directory->source($claims, $phoneNumber !== null, $address !== null);
        $profile = $source->rewrite(Profile::empty(), $claims);
        foreach ($profile->claims() as $name => $value) {
            $this->claims->named($name)?->field()->assertHolds($value);
        }
        $user = $this->addresses->exclusively(
            $tenant,
            $email?->value,
            fn (): User => $this->created($tenant, $directory, $username, $email, $source, $profile, $phoneNumber, $address),
        );
        $this->events->dispatch(new PersonCreated($tenant, $user->subject, $user->createdAt, $context, $directory->author));

        return $user;
    }

    /**
     * @throws DirectoryProvisioningRefusedException
     * @throws InvalidArgumentException
     */
    private function created(
        Tenant $tenant,
        Directory $directory,
        string $username,
        ?EmailAddress $email,
        UserSource $source,
        Profile $profile,
        ?string $phoneNumber,
        ?Address $address,
    ): User {
        if ($email !== null && ! $this->addresses->mayHold($tenant, $email, $source)) {
            throw new DirectoryProvisioningRefusedException(DirectoryProvisioningRefusalReason::AddressHeld);
        }
        $subject = new Subject($this->uuids->opaque()->toRfc4122());
        if ($this->users->findBySubject($tenant, $subject) !== null) {
            throw new DirectoryProvisioningRefusedException(DirectoryProvisioningRefusalReason::DrawnSubjectTaken);
        }
        $now = $this->clock->now();
        try {
            return $this->writes->atomically(fn (): User => $this->written(
                $this->provisioner->create($tenant, $username, $email, $email !== null && $directory->verifies($email), $subject, $source),
                $profile,
                $phoneNumber,
                $address,
                $now,
            ));
        } catch (UserAlreadyExistsException) {
            // Not chained to the caught exception: its message names the username, which this refusal must not tell.
            throw new DirectoryProvisioningRefusedException(DirectoryProvisioningRefusalReason::UsernameHeld);
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function written(User $user, Profile $profile, ?string $phoneNumber, ?Address $address, DateTimeImmutable $now): User
    {
        $user->updateProfile($profile, $now);
        if ($phoneNumber !== null) {
            $user->changePhoneNumber($phoneNumber, false, $now);
        }
        if ($address !== null) {
            $user->changeAddress($address, $now);
        }
        $this->users->save($user);

        return $user;
    }
}
