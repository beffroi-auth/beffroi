<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

/**
 * What created a person other than the tenant itself, by the name the deployment declares it under, and holds what it
 * writes of them (decisions 0002 and 0063).
 */
interface CreatorInterface
{
    /**
     * @return non-empty-string the member of the document of a source that names a creator of this kind, and the kind
     *                          the pages of the person read
     */
    public function kind(): string;

    public function name(): string;

    /**
     * How a refusal and the console name it, its kind first.
     */
    public function told(): string;

    /**
     * Whether the verification of an address or a number it holds is its own too, which no confirmation of the person
     * establishes.
     */
    public function holdsTheVerification(): bool;

    /**
     * Whether the address of a person it created is held by no other person of the tenant (decision 0063).
     */
    public function holdsTheAddressAlone(): bool;
}
