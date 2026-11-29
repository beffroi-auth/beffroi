<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client\Metadata;

use function array_diff_key;
use function array_flip;
use Beffroi\Oidc\Exception\InvalidClientMetadataException;

/**
 * RFC 7591 §2
 */
final readonly class RegisteredMembers implements SelfAssertedMembersInterface, SentMembersInterface
{
    /**
     * @param array<string, mixed> $members
     *
     * @throws InvalidClientMetadataException
     */
    public function __construct(
        private array $members,
    ) {
        MembersOfTheDeployment::refuseIn($this);
    }

    public function source(): string
    {
        return 'the registration the client sent';
    }

    public function members(): array
    {
        return $this->members;
    }

    public function without(array $members): static
    {
        return new self(array_diff_key($this->members, array_flip($members)));
    }
}
