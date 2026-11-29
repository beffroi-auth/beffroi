<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;

/**
 * RFC 7643 §2.5, spec/scim.md section 6.7: eq null matches an unassigned attribute, ne null an assigned one; both
 * are evaluated in memory (section 6.8).
 */
final readonly class NullComparison implements FilterInterface
{
    public function __construct(
        private AttributePath $path,
        private ComparisonOperator $operator,
    ) {
    }

    public function matches(Representation $resource): bool
    {
        return $this->operator->holdsAgainstNull($resource->values($this->path) !== []);
    }

    public function comparesBeyondIdentifiers(): bool
    {
        return ! ($this->path->leaf()->identifier && $this->operator === ComparisonOperator::Equal);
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
        return null;
    }

    public function candidateCondition(bool $counted = false): ?DatabaseConditionInterface
    {
        return null;
    }
}
