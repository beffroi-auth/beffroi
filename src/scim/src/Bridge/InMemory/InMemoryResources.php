<?php

declare(strict_types=1);

namespace Beffroi\Scim\Bridge\InMemory;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\Candidate;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use Beffroi\Scim\Domain\Resource\ResourceTypeInterface;
use Beffroi\Scim\Port\ResourceCandidatesInterface;
use Beffroi\Scim\Port\ResourceIndexInterface;
use function array_filter;
use function array_map;
use function array_slice;
use function array_values;
use function count;

/**
 * The resources of each directory, in the order they were added, their conditions answered as an index answers them.
 */
final class InMemoryResources implements ResourceIndexInterface, ResourceCandidatesInterface
{
    /**
     * @var array<string, list<Candidate>> by directory and resource type
     */
    private array $resources = [];

    public function add(string $directory, ResourceTypeInterface $type, Candidate $resource): void
    {
        $this->resources[self::key($directory, $type)][] = $resource;
    }

    public function count(string $directory, ResourceTypeInterface $type, ?DatabaseConditionInterface $condition): int
    {
        return count($this->meeting($directory, $type, $condition));
    }

    public function countValues(string $directory, ResourceTypeInterface $type, ?DatabaseConditionInterface $condition, AttributePath $attribute): int
    {
        $values = 0;
        foreach ($this->meeting($directory, $type, $condition) as $resource) {
            $values += count($attribute->nodes($resource->representation));
        }

        return $values;
    }

    public function page(string $directory, ResourceTypeInterface $type, DatabaseConditionInterface $condition, int $offset, int $limit): array
    {
        return array_map(
            static fn (Candidate $resource): string => $resource->id,
            array_slice($this->meeting($directory, $type, $condition), $offset, $limit),
        );
    }

    public function open(string $directory, ResourceTypeInterface $type, ?DatabaseConditionInterface $condition, array $paths): iterable
    {
        return $this->meeting($directory, $type, $condition);
    }

    /**
     * @return list<Candidate>
     */
    private function meeting(string $directory, ResourceTypeInterface $type, ?DatabaseConditionInterface $condition): array
    {
        $resources = $this->resources[self::key($directory, $type)] ?? [];
        if ($condition === null) {
            return $resources;
        }

        return array_values(array_filter(
            $resources,
            static fn (Candidate $resource): bool => $condition->accept(new MeetsTheCondition($resource->representation)),
        ));
    }

    private static function key(string $directory, ResourceTypeInterface $type): string
    {
        return $directory . "\0" . $type->name();
    }
}
