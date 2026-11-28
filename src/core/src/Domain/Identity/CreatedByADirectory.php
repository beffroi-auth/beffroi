<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

use Beffroi\Core\Domain\Author\ADirectory;
use Beffroi\Core\Domain\Encoding\Document;
use Beffroi\Core\Exception\InvalidArgumentException;
use function sprintf;

/**
 * Decision 0063
 *
 * A directory, by the name the deployment declares it under: the address of a person it created is held by nobody else,
 * and a verification is earned by the person, outside the domains of the directory.
 */
final readonly class CreatedByADirectory implements CreatorInterface
{
    public const string KIND = ADirectory::KIND;

    public string $name;

    /**
     * @throws InvalidArgumentException when the name is one no directory is declared under
     */
    public function __construct(string $name)
    {
        $this->name = new ADirectory($name)->name();
    }

    /**
     * @throws InvalidArgumentException when the document names it otherwise than by its declared name
     */
    public static function fromDocument(Document $document): ?self
    {
        $name = $document->nullableString(self::KIND);

        return $name === null ? null : new self($name);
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
