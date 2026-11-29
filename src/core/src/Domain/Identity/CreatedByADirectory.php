<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

use Beffroi\Core\Domain\Author\ADirectory;
use Beffroi\Core\Exception\InvalidArgumentException;
use function sprintf;

/**
 * Decision 0063
 *
 * A directory, by the name the deployment declares it under, held to the rule of its author where it is declared
 * (`Directory`) and read back as it was written: the address of a person it created is held by nobody else, and a
 * verification is earned by the person, outside the domains of the directory.
 */
final readonly class CreatedByADirectory implements CreatorInterface
{
    public const string KIND = ADirectory::KIND;

    /**
     * @throws InvalidArgumentException when it is unnamed
     */
    public function __construct(
        public string $name,
    ) {
        if ($name === '') {
            throw new InvalidArgumentException('A directory that created a person is named.');
        }
    }

    public function kind(): string
    {
        return self::KIND;
    }

    public function name(): string
    {
        return $this->name;
    }

    public function told(): string
    {
        return sprintf('directory "%s"', $this->name);
    }

    public function holdsTheVerification(): bool
    {
        return false;
    }

    public function holdsTheAddressAlone(): bool
    {
        return true;
    }
}
