<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client\Metadata;

use function array_key_exists;
use function array_map;
use function array_keys;
use Beffroi\Oidc\Exception\LogicException;
use function sprintf;

/**
 * RFC 7591 §2, §3.1.1
 *
 * A member a source carries as null is not carried: a configuration tree writes null for every option nobody set.
 */
final readonly class ClientMetadata
{
    /**
     * @param non-empty-list<ClientMetadataSourceInterface> $sources the first one wins
     */
    public function __construct(
        private array $sources,
    ) {
    }

    public function has(string $member): bool
    {
        return $this->carrying($member) !== null;
    }

    public function value(string $member): mixed
    {
        $source = $this->carrying($member);

        return $source === null ? null : $source->members()[$member];
    }

    /**
     * @throws LogicException
     *
     * @return non-empty-string
     */
    public function sourceOf(string $member): string
    {
        $source = $this->carrying($member);
        if ($source === null) {
            throw new LogicException(sprintf('No source of this registration carries a "%s".', $member));
        }

        return $source->source();
    }

    public function isSelfAsserted(string $member): bool
    {
        return $this->carrying($member) instanceof SelfAssertedMembersInterface;
    }

    /**
     * @return array<string, mixed> each member a provisioning source answers for, with its value
     */
    public function provisioned(): array
    {
        $provisioned = [];
        foreach ($this->members() as $member) {
            $source = $this->carrying($member);
            if ($source instanceof ProvisionedMembersInterface) {
                $provisioned[$member] = $source->members()[$member];
            }
        }

        return $provisioned;
    }

    /**
     * @return list<string>
     */
    public function members(): array
    {
        $members = [];
        foreach ($this->sources as $source) {
            $members += $source->members();
        }

        // A member named by digits is an integer key of a PHP array.
        return array_map(static fn (int|string $member): string => (string) $member, array_keys($members));
    }

    private function carrying(string $member): ?ClientMetadataSourceInterface
    {
        foreach ($this->sources as $source) {
            $members = $source->members();
            if (array_key_exists($member, $members) && $members[$member] !== null) {
                return $source;
            }
        }

        return null;
    }
}
