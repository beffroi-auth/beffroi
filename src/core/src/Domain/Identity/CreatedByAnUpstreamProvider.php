<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

use Beffroi\Core\Domain\Encoding\Document;
use Beffroi\Core\Exception\InvalidArgumentException;
use function sprintf;

/**
 * An identity provider the tenant federates with, by the name a linked identity names it (decision 0002): the address
 * it holds is the one it verified, and its next sign-in writes the verification back.
 */
final readonly class CreatedByAnUpstreamProvider implements CreatorInterface
{
    public const string KIND = 'provider';

    public string $name;

    /**
     * @throws InvalidArgumentException when it is unnamed
     */
    public function __construct(string $name)
    {
        if ($name === '') {
            throw new InvalidArgumentException('An upstream provider that created a person is named.');
        }
        $this->name = $name;
    }

    /**
     * @throws InvalidArgumentException when the document names it otherwise than by a string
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
        return sprintf('upstream provider "%s"', $this->name);
    }

    public function holdsTheVerification(): bool
    {
        return true;
    }

    public function holdsTheAddressAlone(): bool
    {
        return false;
    }
}
