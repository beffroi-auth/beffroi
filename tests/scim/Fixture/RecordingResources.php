<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use Beffroi\Scim\Bridge\InMemory\InMemoryResources;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use Beffroi\Scim\Domain\Resource\ResourceTypeInterface;
use Beffroi\Scim\Port\ResourceCandidatesInterface;
use Beffroi\Scim\Port\ResourceIndexInterface;
use function implode;

/**
 * The in-memory resources, each condition they are asked written down by the call that asked it.
 */
final class RecordingResources implements ResourceIndexInterface, ResourceCandidatesInterface
{
    /**
     * @var list<string> "count", "page" or "open", then what its condition asks, or "every resource"
     */
    public array $asked = [];

    public function __construct(
        private readonly InMemoryResources $resources,
    ) {
    }

    public function count(string $directory, ResourceTypeInterface $type, ?DatabaseConditionInterface $condition): int
    {
        $this->record('count', $condition);

        return $this->resources->count($directory, $type, $condition);
    }

    public function page(string $directory, ResourceTypeInterface $type, DatabaseConditionInterface $condition, int $offset, int $limit): array
    {
        $this->record('page', $condition);

        return $this->resources->page($directory, $type, $condition, $offset, $limit);
    }

    public function open(string $directory, ResourceTypeInterface $type, ?DatabaseConditionInterface $condition): iterable
    {
        $this->record('open', $condition);

        return $this->resources->open($directory, $type, $condition);
    }

    private function record(string $call, ?DatabaseConditionInterface $condition): void
    {
        $this->asked[] = $condition === null ? $call . ': every resource' : $call . ': ' . implode(', ', $condition->accept(new ConditionLeaves()));
    }
}
