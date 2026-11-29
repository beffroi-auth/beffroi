<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

use Beffroi\Core\Exception\InvalidArgumentException;
use function sprintf;

/**
 * An identity provider the tenant federates with, by the name a linked identity names it (decision 0002): the address
 * it holds is the one it verified, its next sign-in writes the verification back, and nobody else holds it (decision
 * 0063).
 */
final readonly class CreatedByAnUpstreamProvider implements CreatorInterface
{
    public const string KIND = 'provider';

    /**
     * @throws InvalidArgumentException when it is unnamed
     */
    public function __construct(
        public string $name,
    ) {
        if ($name === '') {
            throw new InvalidArgumentException('An upstream provider that created a person is named.');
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
        return sprintf('upstream provider "%s"', $this->name);
    }

    public function holdsTheVerification(): bool
    {
        return true;
    }

    public function holdsTheAddressAlone(): bool
    {
        return true;
    }
}
