<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Client;

/**
 * @internal what ClientMetadataReader takes for the members a registration leaves out, or applies in place of what it
 *           sends, while it reads it
 */
final class ProvisionedMembers
{
    /**
     * @var array<string, mixed>
     */
    private array $members = [];

    public function record(string $member, mixed $value): void
    {
        $this->members[$member] = $value;
    }

    /**
     * @return array<string, mixed>
     */
    public function members(): array
    {
        return $this->members;
    }
}
