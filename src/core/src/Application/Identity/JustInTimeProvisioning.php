<?php

declare(strict_types=1);

namespace Beffroi\Core\Application\Identity;

use Beffroi\Core\Application\Group\MembershipAlreadyHeldException;
use Beffroi\Core\Domain\Author\AnUpstreamProvider;
use Beffroi\Core\Application\Group\UpstreamMembershipChange;
use Beffroi\Core\Application\Group\UpstreamMemberships;
use Beffroi\Core\Domain\Event\PersonProvisioned;
use Beffroi\Core\Domain\Event\GroupMembershipAdded;
use Beffroi\Core\Domain\Event\GroupMembershipRemoved;
use Beffroi\Core\Domain\Group\GroupMapping;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\EmailDomain;
use Beffroi\Core\Domain\Identity\LinkedIdentity;
use Beffroi\Core\Domain\Identity\Profile;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Identity\UpstreamProvider;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Precis\UsernameCaseMapped;
use Beffroi\Core\Domain\Session\RequestContext;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Exception\InvalidArgumentException;
use Beffroi\Core\Exception\UsernameRefusedException;
use Beffroi\Core\Exception\UsernameUniquenessPendingException;
use Beffroi\Core\Port\AtomicWritesInterface;
use Beffroi\Core\Port\LinkedIdentityRepositoryInterface;
use Beffroi\Core\Port\ReservedUsernamesInterface;
use Beffroi\Core\Port\UserRepositoryInterface;
use Beffroi\Core\Port\UuidGeneratorInterface;
use DateTimeImmutable;
use Psr\Clock\ClockInterface;
use Psr\EventDispatcher\EventDispatcherInterface;

/**
 * Finds the person an upstream provider names by its linked identity (provider, subject), never by its
 * address, and creates it at the first sign-in.
 */
final readonly class JustInTimeProvisioning
{
    public function __construct(
        private LinkedIdentityRepositoryInterface $identities,
        private UserRepositoryInterface $users,
        private UserProvisioner $provisioner,
        private IdentityLinker $linker,
        private EventDispatcherInterface $events,
        private ClockInterface $clock,
        private AtomicWritesInterface $writes,
        private UuidGeneratorInterface $uuids,
        private UpstreamMemberships $memberships,
        private ReservedUsernamesInterface $reservedUsernames,
        private HeldAddresses $addresses,
    ) {
    }

    /**
     * @param array<string, string> $claims by the names of OIDC Core §5.1
     * @param list<mixed> $asserted
     *
     * @throws UpstreamProvisioningRefusedException
     * @throws InvalidArgumentException when the subject is empty, a claim is said in a form the profile refuses, or a provider that maps groups is named as no author can be
     */
    public function personNamedBy(
        Tenant $tenant,
        UpstreamProvider $provider,
        string $subject,
        EmailAddress $email,
        array $claims,
        RequestContext $context,
        ?string $phoneNumber = null,
        ?GroupMapping $groups = null,
        array $asserted = [],
    ): User {
        // Before the lookup: the linked identity refuses an empty subject, and the person created for it would
        // be left without one.
        if ($subject === '') {
            throw new InvalidArgumentException('A person an upstream provider names carries the subject it gave.');
        }
        $snapshot = [...$claims, UpstreamProvider::EMAIL => $email->value];
        if ($phoneNumber !== null) {
            $snapshot[UpstreamProvider::PHONE_NUMBER] = $phoneNumber;
        }
        $linked = $this->identities->find($tenant, $provider->name, $subject);
        // The check of the address and the unit that writes it under one lock, against a directory writing it meanwhile.
        if ($linked === null) {
            return $this->addresses->exclusively(
                $tenant,
                $email->value,
                fn (): User => $this->created($tenant, $provider, $subject, $email, $claims, $snapshot, $context, $phoneNumber, $groups, $asserted),
            );
        }
        $user = $linked->user;
        // Before any write, the snapshot of an identity the console linked included: a disabled person follows the
        // provider no more.
        if (! $user->isEnabled()) {
            throw new UpstreamProvisioningRefusedException(UpstreamProvisioningRefusalReason::PersonDisabled);
        }
        if (! $provider->isTheSourceOf($user)) {
            $this->writes->atomically(fn (): LinkedIdentity => $this->linker->link($user, $provider->name, $subject, $snapshot));

            return $user;
        }
        $author = self::authorOfTheMemberships($provider, $groups);
        $change = $this->addresses->exclusively(
            $tenant,
            $email->value,
            fn (): ?UpstreamMembershipChange => $this->refreshed(
                $tenant,
                $user,
                $provider,
                $subject,
                $email,
                $claims,
                $snapshot,
                $phoneNumber,
                $groups,
                $asserted,
            ),
        );
        $this->announceMemberships($user, $author, $change, $context);

        return $user;
    }

    /**
     * @param array<string, string> $claims
     * @param array<string, string> $snapshot
     * @param list<mixed> $asserted
     *
     * @throws UpstreamProvisioningRefusedException
     * @throws InvalidArgumentException
     */
    private function refreshed(
        Tenant $tenant,
        User $user,
        UpstreamProvider $provider,
        string $subject,
        EmailAddress $email,
        array $claims,
        array $snapshot,
        ?string $phoneNumber,
        ?GroupMapping $groups,
        array $asserted,
    ): ?UpstreamMembershipChange {
        $source = $provider->source($claims, $phoneNumber !== null);
        $profile = $source->rewrite($user->profile, $claims);
        $this->assertAnswersFor($provider, $email);
        if (! ($user->email?->isTheSameMailboxAs($email) ?? false)) {
            $this->assertNobodyHolds($tenant, $email, $user);
        }
        // An address that is no username is written, and the person keeps the username they hold.
        $renamed = $user->username !== $email->value && self::isAUsername($email);
        if ($renamed) {
            $this->assertNobodyIsNamed($tenant, $email, $user);
        }
        $now = $this->clock->now();
        try {
            return $this->writes->atomically(function () use (
                $user,
                $provider,
                $subject,
                $email,
                $source,
                $profile,
                $snapshot,
                $now,
                $renamed,
                $phoneNumber,
                $groups,
                $asserted,
            ): ?UpstreamMembershipChange {
                $user->heldBy($source, $now);
                $user->changeEmail($email, true, $now);
                if ($renamed) {
                    $user->rename($email->value, $now);
                }
                $user->updateProfile($profile, $now);
                $this->writePhoneNumber($user, $phoneNumber, $now);
                $this->users->save($user);
                $this->linker->link($user, $provider->name, $subject, $snapshot);

                return $this->writeGroups($user, $groups, $asserted);
            });
        } catch (UserAlreadyExistsException) {
            // Another sign-in gave the address as a username between the check and the unit.
            throw new UpstreamProvisioningRefusedException(UpstreamProvisioningRefusalReason::AddressHeld);
        } catch (UsernameUniquenessPendingException) {
            throw new UpstreamProvisioningRefusedException(UpstreamProvisioningRefusalReason::UsernameUniquenessPending);
        } catch (MembershipAlreadyHeldException) {
            throw new UpstreamProvisioningRefusedException(UpstreamProvisioningRefusalReason::MembershipWrittenMeanwhile);
        }
    }

    /**
     * @param array<string, string> $claims
     * @param array<string, string> $snapshot
     * @param list<mixed> $asserted
     *
     * @throws UpstreamProvisioningRefusedException
     * @throws InvalidArgumentException
     */
    private function created(
        Tenant $tenant,
        UpstreamProvider $provider,
        string $subject,
        EmailAddress $email,
        array $claims,
        array $snapshot,
        RequestContext $context,
        ?string $phoneNumber,
        ?GroupMapping $groups,
        array $asserted,
    ): User {
        $source = $provider->source($claims, $phoneNumber !== null);
        $profile = $source->rewrite(Profile::empty(), $claims);
        $this->assertAnswersFor($provider, $email);
        $this->assertNobodyHolds($tenant, $email);
        if (! self::isAUsername($email)) {
            throw new UpstreamProvisioningRefusedException(UpstreamProvisioningRefusalReason::UsernameRefused);
        }
        $this->assertNobodyIsNamed($tenant, $email);
        $person = new Subject($this->uuids->opaque()->toRfc4122());
        if ($this->users->findBySubject($tenant, $person) !== null) {
            throw new UpstreamProvisioningRefusedException(UpstreamProvisioningRefusalReason::DrawnSubjectTaken);
        }
        $author = self::authorOfTheMemberships($provider, $groups);
        $now = $this->clock->now();
        // All or none: a person kept without its linked identity is found by no sign-in, yet holds its address.
        try {
            [$user, $change] = $this->writes->atomically(function () use (
                $tenant,
                $provider,
                $subject,
                $email,
                $source,
                $profile,
                $snapshot,
                $now,
                $person,
                $phoneNumber,
                $groups,
                $asserted,
            ): array {
                $user = $this->provisioner->create($tenant, $email->value, $email, true, $person, $source);
                $user->updateProfile($profile, $now);
                $this->writePhoneNumber($user, $phoneNumber, $now);
                $this->users->save($user);
                $this->linker->link($user, $provider->name, $subject, $snapshot);

                return [$user, $this->writeGroups($user, $groups, $asserted)];
            });
        } catch (IdentityAlreadyLinkedException|UserAlreadyExistsException) {
            // Not chained to the caught exception: its message names the person, which this refusal must not tell.
            throw new UpstreamProvisioningRefusedException(UpstreamProvisioningRefusalReason::IdentityLinkedMeanwhile);
        } catch (UsernameUniquenessPendingException) {
            throw new UpstreamProvisioningRefusedException(UpstreamProvisioningRefusalReason::UsernameUniquenessPending);
        }
        $this->events->dispatch(new PersonProvisioned($now, $tenant, $user->subject, $provider->name, $context));
        $this->announceMemberships($user, $author, $change, $context);

        return $user;
    }

    private function writePhoneNumber(User $user, ?string $phoneNumber, DateTimeImmutable $now): void
    {
        if ($phoneNumber !== null && $phoneNumber !== $user->phoneNumber) {
            $user->changePhoneNumber($phoneNumber, false, $now);
        }
    }

    /**
     * @param list<mixed> $asserted
     */
    private function writeGroups(User $user, ?GroupMapping $groups, array $asserted): ?UpstreamMembershipChange
    {
        return $groups === null ? null : $this->memberships->replace($user, $asserted, $groups);
    }

    /**
     * Before the unit: an entity ID the author cannot hold refuses the sign-in before anything is written, not after.
     *
     * @throws InvalidArgumentException
     */
    private static function authorOfTheMemberships(UpstreamProvider $provider, ?GroupMapping $groups): ?AnUpstreamProvider
    {
        return $groups === null ? null : new AnUpstreamProvider($provider->name);
    }

    private function announceMemberships(User $user, ?AnUpstreamProvider $author, ?UpstreamMembershipChange $change, RequestContext $context): void
    {
        if ($author === null || $change === null) {
            return;
        }
        foreach ($change->removed as $group) {
            $this->events->dispatch(
                new GroupMembershipRemoved($user->tenant, $user->subject, $group->id, $group->name, $change->replacedAt, $context, $author),
            );
        }
        foreach ($change->granted as $group) {
            $this->events->dispatch(new GroupMembershipAdded($user->tenant, $user->subject, $group->id, $group->name, $change->replacedAt, $context, $author));
        }
    }

    /**
     * @throws UpstreamProvisioningRefusedException
     */
    private function assertAnswersFor(UpstreamProvider $provider, EmailAddress $email): void
    {
        try {
            $domain = EmailDomain::ofAddress($email->value);
        } catch (InvalidArgumentException) {
            throw new UpstreamProvisioningRefusedException(UpstreamProvisioningRefusalReason::OutsideItsDomains);
        }
        if (! $provider->answersFor($domain)) {
            throw new UpstreamProvisioningRefusedException(UpstreamProvisioningRefusalReason::OutsideItsDomains);
        }
    }

    /**
     * @throws UpstreamProvisioningRefusedException
     */
    private function assertNobodyHolds(Tenant $tenant, EmailAddress $email, ?User $except = null): void
    {
        foreach ($this->users->findAllByEmail($tenant, $email) as $holder) {
            if ($except === null || ! $holder->id->equals($except->id)) {
                throw new UpstreamProvisioningRefusedException(UpstreamProvisioningRefusalReason::AddressHeld);
            }
        }
    }

    /**
     * RFC 8265 §3.3: the address names the person.
     */
    private static function isAUsername(EmailAddress $email): bool
    {
        try {
            UsernameCaseMapped::enforce($email->value);
        } catch (UsernameRefusedException) {
            return false;
        }

        return true;
    }

    /**
     * A reserved name is held too, refused here and not by the unit, where it would read as a sign-in written meanwhile.
     *
     * @throws UpstreamProvisioningRefusedException
     */
    private function assertNobodyIsNamed(Tenant $tenant, EmailAddress $email, ?User $except = null): void
    {
        $named = $this->users->findByUsername($tenant, $email->value);
        if ($named !== null && ($except === null || ! $named->id->equals($except->id))) {
            throw new UpstreamProvisioningRefusedException(UpstreamProvisioningRefusalReason::AddressHeld);
        }
        if ($this->reservedUsernames->isReserved($tenant, $email->value)) {
            throw new UpstreamProvisioningRefusedException(UpstreamProvisioningRefusalReason::AddressHeld);
        }
    }
}
