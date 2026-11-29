<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

/**
 * Decision 0063
 */
final readonly class DirectoryCreatorKind implements CreatorKindInterface
{
    public function kind(): string
    {
        return CreatedByADirectory::KIND;
    }

    public function named(string $name): CreatorInterface
    {
        return new CreatedByADirectory($name);
    }
}
