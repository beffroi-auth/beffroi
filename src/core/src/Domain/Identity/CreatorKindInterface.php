<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

use Beffroi\Core\Exception\InvalidArgumentException;

/**
 * A kind of what creates a person, which reads back a creator of its kind by the name it was written under.
 */
interface CreatorKindInterface
{
    /**
     * @return non-empty-string the member of the document of a source that names a creator of this kind
     */
    public function kind(): string;

    /**
     * @throws InvalidArgumentException when the name is none a creator of this kind is written under
     */
    public function named(string $name): CreatorInterface;
}
