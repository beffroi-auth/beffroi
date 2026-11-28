<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

use Beffroi\Core\Domain\Encoding\Document;
use Beffroi\Core\Exception\InvalidArgumentException;
use function array_values;
use function implode;
use function in_array;
use function is_string;
use function sprintf;

final readonly class UserSource
{
    public const string CLAIMS = 'claims';

    /**
     * @var list<string> OIDC Core §5.1 names
     */
    public array $claims;

    /**
     * @param CreatorInterface|null $creator null for a person of the tenant itself
     * @param list<string> $claims
     *
     * @throws InvalidArgumentException when a claim is unnamed, or a local source holds a claim
     */
    public function __construct(
        public ?CreatorInterface $creator = null,
        array $claims = [],
    ) {
        if ($creator === null && $claims !== []) {
            throw new InvalidArgumentException('A local source holds no claim of the person it created.');
        }
        $held = [];
        foreach ($claims as $claim) {
            if ($claim === '') {
                throw new InvalidArgumentException('A claim the source of a person holds has a name.');
            }
            if (! in_array($claim, $held, true)) {
                $held[] = $claim;
            }
        }
        $this->claims = $held;
    }

    public static function local(): self
    {
        return new self();
    }

    /**
     * @param list<string> $claims OIDC Core §5.1 names
     *
     * @throws InvalidArgumentException when the provider is unnamed
     */
    public static function upstream(string $provider, array $claims): self
    {
        return new self(new CreatedByAnUpstreamProvider($provider), $claims);
    }

    /**
     * Decision 0063
     *
     * @param list<string> $claims OIDC Core §5.1 names
     *
     * @throws InvalidArgumentException when the name is one no directory is declared under
     */
    public static function directory(string $directory, array $claims): self
    {
        return new self(new CreatedByADirectory($directory), $claims);
    }

    public function isLocal(): bool
    {
        return $this->creator === null;
    }

    /**
     * A directory is never the upstream provider of the same name, nor one provider another.
     */
    public function isCreatedBy(?CreatorInterface $creator): bool
    {
        if ($this->creator === null || $creator === null) {
            return $this->creator === $creator;
        }

        return $this->creator->kind() === $creator->kind() && $this->creator->name() === $creator->name();
    }

    public function holds(string $claim): bool
    {
        return in_array($claim, $this->claims, true);
    }

    /**
     * What the source sets again at its next write, which no confirmation of the person establishes meanwhile.
     */
    public function holdsTheVerificationOf(string $claim): bool
    {
        return $this->holds($claim) && ($this->creator?->holdsTheVerification() ?? false);
    }

    /**
     * Decision 0063
     */
    public function holdsTheAddressAlone(): bool
    {
        return $this->creator?->holdsTheAddressAlone() ?? false;
    }

    /**
     * @param array<string, string> $said by OIDC Core §5.1 name
     *
     * @throws InvalidArgumentException when a claim it holds is said in a form the profile refuses
     */
    public function rewrite(Profile $profile, array $said): Profile
    {
        $written = [];
        foreach ($said as $claim => $value) {
            if ($this->holds($claim)) {
                $written[$claim] = $value;
            }
        }

        return $profile->describedWith($written);
    }

    /**
     * What a source holds is its own: its next write would set it back, a client reading the edit meanwhile.
     *
     * @param list<string> $changed
     *
     * @throws InvalidArgumentException when the source holds one of them
     */
    public function assertLeaves(array $changed): void
    {
        $held = [];
        foreach ($changed as $claim) {
            if ($this->holds($claim)) {
                $held[$claim] = $claim;
            }
        }
        if ($held === [] || $this->creator === null) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            'The %s created this person and holds "%s": a manual description does not change what its source holds.',
            $this->creator->told(),
            implode('", "', array_values($held)),
        ));
    }

    /**
     * @return array<string, string|list<string>>|null the name of the creator under its kind, then the claims it holds
     */
    public function toDocument(): ?array
    {
        if ($this->creator === null) {
            return null;
        }

        return [
            $this->creator->kind() => $this->creator->name(),
            self::CLAIMS => $this->claims,
        ];
    }

    /**
     * @param array<array-key, mixed>|null $document
     *
     * @throws InvalidArgumentException
     */
    public static function fromDocument(?array $document): self
    {
        if ($document === null) {
            return self::local();
        }
        $read = new Document($document);
        $upstream = CreatedByAnUpstreamProvider::fromDocument($read);
        $directory = CreatedByADirectory::fromDocument($read);
        if (($upstream === null) === ($directory === null)) {
            throw new InvalidArgumentException('The document of a source names the upstream provider or the directory that created the person, and only one of them.');
        }
        $claims = [];
        foreach ($read->entries(self::CLAIMS) as $claim) {
            if (! is_string($claim)) {
                throw new InvalidArgumentException('The claims the source of a person holds are names.');
            }
            $claims[] = $claim;
        }

        return new self($upstream ?? $directory, $claims);
    }
}
