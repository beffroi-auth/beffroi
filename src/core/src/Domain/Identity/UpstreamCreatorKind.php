<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

final readonly class UpstreamCreatorKind implements CreatorKindInterface
{
    public function kind(): string
    {
        return CreatedByAnUpstreamProvider::KIND;
    }

    public function named(string $name): CreatorInterface
    {
        return new CreatedByAnUpstreamProvider($name);
    }
}
