<?php

declare(strict_types=1);

namespace Beffroi\Core\Application\Identity;

use Beffroi\Core\Domain\Encoding\Document;
use Beffroi\Core\Domain\Identity\CreatorKindInterface;
use Beffroi\Core\Domain\Identity\UserSource;
use Beffroi\Core\Exception\InvalidArgumentException;
use function is_string;
use function sprintf;

/**
 * The source of a person read back from the document `UserSource::toDocument()` wrote, by the kinds of creator the
 * wiring holds: a kind of creator is a class added, never a member read here.
 */
final readonly class StoredUserSource
{
    private const string ONE_CREATOR = 'The document of a source names what created the person by one kind this provider writes, and by one only.';

    /**
     * @var array<non-empty-string, CreatorKindInterface>
     */
    private array $kinds;

    /**
     * @param iterable<CreatorKindInterface> $kinds
     *
     * @throws InvalidArgumentException when two kinds give themselves one name, or one gives itself the name of the claims
     */
    public function __construct(iterable $kinds)
    {
        $wired = [];
        foreach ($kinds as $kind) {
            if ($kind->kind() === UserSource::CLAIMS || isset($wired[$kind->kind()])) {
                throw new InvalidArgumentException(sprintf(
                    'A kind of creator gives itself the name "%s", which another member of a source already carries.',
                    $kind->kind(),
                ));
            }
            $wired[$kind->kind()] = $kind;
        }
        $this->kinds = $wired;
    }

    /**
     * @param array<array-key, mixed>|null $document null for a person of the tenant itself
     *
     * @throws InvalidArgumentException when the document names no wired kind, or more than one, or claims that are not names
     */
    public function of(?array $document): UserSource
    {
        if ($document === null) {
            return UserSource::local();
        }
        $read = new Document($document);
        $creator = null;
        foreach ($this->kinds as $member => $kind) {
            $name = $read->nullableString($member);
            if ($name === null) {
                continue;
            }
            if ($creator !== null) {
                throw new InvalidArgumentException(self::ONE_CREATOR);
            }
            $creator = $kind->named($name);
        }
        if ($creator === null) {
            throw new InvalidArgumentException(self::ONE_CREATOR);
        }
        $claims = [];
        foreach ($read->entries(UserSource::CLAIMS) as $claim) {
            if (! is_string($claim)) {
                throw new InvalidArgumentException('The claims the source of a person holds are names.');
            }
            $claims[] = $claim;
        }

        return new UserSource($creator, $claims);
    }
}
