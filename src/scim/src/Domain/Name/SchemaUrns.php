<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Name;

use Beffroi\Scim\Domain\Schema\SchemaInterface;
use function iterator_to_array;
use function str_starts_with;
use function strlen;
use function strtolower;
use function substr;
use function usort;

/**
 * P-21: the URN of a schema a name begins with, the longest first, so that no URN is ever read as an attribute of a
 * shorter one; a name of a body and a name of a filter are resolved by it alike.
 */
final readonly class SchemaUrns
{
    /**
     * @var list<SchemaInterface>
     */
    private array $longestFirst;

    /**
     * @param iterable<SchemaInterface> $schemas
     */
    public function __construct(iterable $schemas)
    {
        $longestFirst = iterator_to_array($schemas, false);
        usort($longestFirst, static fn (SchemaInterface $one, SchemaInterface $other): int => strlen($other->urn()) <=> strlen($one->urn()));
        $this->longestFirst = $longestFirst;
    }

    /**
     * @param string $folded a name folded by ASCII
     *
     * @return array{SchemaInterface, string|null}|null the schema and what follows its URN and its colon, null when
     *                                                  the name is the URN itself, its container; null when no URN of
     *                                                  the schemas begins the name
     */
    public function split(string $folded): ?array
    {
        foreach ($this->longestFirst as $schema) {
            $urn = strtolower($schema->urn());
            if ($folded === $urn) {
                return [$schema, null];
            }
            if (str_starts_with($folded, $urn . ':')) {
                return [$schema, substr($folded, strlen($urn) + 1)];
            }
        }

        return null;
    }
}
