<?php

declare(strict_types=1);

namespace Beffroi\Scim\Application\Filter;

use function array_slice;
use function count;

/**
 * The resources a filter matched, listed whole: those it evaluated in memory, or those it makes acts of.
 */
final readonly class MatchedResources implements FilteredResourcesInterface
{
    /**
     * @param list<string> $matched
     * @param bool         $acts    whether each of them is an act (P-11)
     */
    public function __construct(
        private array $matched,
        private bool $acts,
    ) {
    }

    public function total(): int
    {
        return count($this->matched);
    }

    public function page(int $offset, int $limit): array
    {
        return array_slice($this->matched, $offset, $limit);
    }

    public function acts(): array
    {
        return $this->acts ? $this->matched : [];
    }
}
