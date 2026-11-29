<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use Beffroi\Scim\Domain\Filter\Database\PresentInTheDatabase;

/**
 * RFC 7644 §3.4.2.2, Table 3, pr: a value that is neither null nor empty, or a complex value that holds one.
 */
final readonly class Presence implements FilterInterface
{
    public function __construct(
        private AttributePath $path,
    ) {
    }

    public function matches(Representation $resource): bool
    {
        return $resource->isPresent($this->path);
    }

    public function comparesBeyondIdentifiers(): bool
    {
        return ! $this->path->leaf()->identifier;
    }

    public function valuesCompared(): ValuesCompared
    {
        return ValuesCompared::ofAComparisonOn($this->path);
    }

    public function paths(): array
    {
        return [$this->path->outsideAValuePath()];
    }

    public function exactCondition(bool $counted = false): ?DatabaseConditionInterface
    {
        return $this->path->insideAValuePath ? null : $this->condition($counted);
    }

    public function candidateCondition(bool $counted = false): ?DatabaseConditionInterface
    {
        return $this->condition($counted);
    }

    /**
     * @param bool $counted whether the condition is the one a bound is counted on, which no personal value decides
     */
    private function condition(bool $counted): ?DatabaseConditionInterface
    {
        $leaf = $this->path->leaf();

        return $leaf->presenceInTheDatabase && ! ($counted && $leaf->personal) ? new PresentInTheDatabase($this->path->outsideAValuePath()) : null;
    }
}
