<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use Beffroi\Scim\Domain\Filter\Database\NoneOf;

/**
 * RFC 7644 §3.4.2.2, Table 4, not.
 */
final readonly class Negation implements FilterInterface
{
    public function __construct(
        private FilterInterface $filter,
    ) {
    }

    public function matches(Representation $resource): bool
    {
        return ! $this->filter->matches($resource);
    }

    public function comparesBeyondIdentifiers(): bool
    {
        return $this->filter->comparesBeyondIdentifiers();
    }

    public function valuesCompared(): ValuesCompared
    {
        return $this->filter->valuesCompared();
    }

    public function paths(): array
    {
        return $this->filter->paths();
    }

    public function exactCondition(bool $counted = false): ?DatabaseConditionInterface
    {
        $condition = $this->filter->exactCondition($counted);

        return $condition === null ? null : new NoneOf($condition);
    }

    /**
     * Section 6.8: what a not matches is no subset of anything its filter has candidates for, unless the database
     * answers that filter whole.
     */
    public function candidateCondition(bool $counted = false): ?DatabaseConditionInterface
    {
        return $this->exactCondition($counted);
    }
}
