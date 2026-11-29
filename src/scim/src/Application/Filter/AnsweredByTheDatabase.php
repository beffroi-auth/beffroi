<?php

declare(strict_types=1);

namespace Beffroi\Scim\Application\Filter;

use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use Beffroi\Scim\Domain\Resource\ResourceTypeInterface;
use Beffroi\Scim\Port\ResourceIndexInterface;

/**
 * A filter the database answers whole and that writes no act: its pages are read from the database, none of its
 * resources opened.
 */
final readonly class AnsweredByTheDatabase implements FilteredResourcesInterface
{
    public function __construct(
        private ResourceIndexInterface $index,
        private string $directory,
        private ResourceTypeInterface $type,
        private DatabaseConditionInterface $condition,
        private int $total,
    ) {
    }

    public function total(): int
    {
        return $this->total;
    }

    public function page(int $offset, int $limit): array
    {
        return $this->index->page($this->directory, $this->type, $this->condition, $offset, $limit);
    }

    public function acts(): array
    {
        return [];
    }
}
