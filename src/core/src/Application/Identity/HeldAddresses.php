<?php

declare(strict_types=1);

namespace Beffroi\Core\Application\Identity;

use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Identity\UserSource;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Port\ExclusiveAddressesInterface;
use Beffroi\Core\Port\UserRepositoryInterface;
use Closure;

/**
 * Decisions 0063 and 0064, spec/scim.md P-2, P-14
 *
 * An address a person of a directory or of an upstream provider holds is held by no other person, of that source or of
 * any other: two local persons alone may share one. A write that gives an address through it waits for any other such
 * write.
 */
final readonly class HeldAddresses
{
    public function __construct(
        private UserRepositoryInterface $users,
        private ExclusiveAddressesInterface $sections,
    ) {
    }

    /**
     * @template T
     *
     * @param string|null $address the address the writes give, as it was said; none for writes that give none
     * @param Closure(): T $writes
     *
     * @param-immediately-invoked-callable $writes
     *
     * @return T
     */
    public function exclusively(Tenant $tenant, ?string $address, Closure $writes): mixed
    {
        return $address === null ? $writes() : $this->sections->exclusivelyFor($tenant, $address, $writes);
    }

    /**
     * A source that holds the address alone finds it held as a mailbox or as a username, as the first sign-in through an
     * upstream provider finds it (beffroi-auth/beffroi#781); any other finds it held by a person whose source holds it
     * alone.
     *
     * @param User|null $holder the person who would hold it, whom it does not count among the others
     */
    public function mayHold(Tenant $tenant, EmailAddress $address, UserSource $source, ?User $holder = null): bool
    {
        $alone = $source->holdsTheAddressAlone();
        foreach ($this->users->findAllByEmail($tenant, $address) as $other) {
            if ($holder !== null && $other->id->equals($holder->id)) {
                continue;
            }
            if ($alone || $other->source->holdsTheAddressAlone()) {
                return false;
            }
        }
        if (! $alone) {
            return true;
        }
        $named = $this->users->findByUsername($tenant, $address->value);

        return $named === null || $holder !== null && $named->id->equals($holder->id);
    }
}
