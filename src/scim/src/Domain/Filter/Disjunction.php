<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Database\AnyOf;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;

/**
 * RFC 7644 §3.4.2.2, Table 4, or.
 */
final readonly class Disjunction implements FilterInterface
{
    public function __construct(
        private FilterInterface $left,
        private FilterInterface $right,
    ) {
    }

    /**
     * Section 6.8: both sides are evaluated, whatever the first answers.
     */
    public function matches(Representation $resource): bool
    {
        $left = $this->left->matches($resource);
        $right = $this->right->matches($resource);

        return $left || $right;
    }

    public function comparesBeyondIdentifiers(): bool
    {
        return $this->left->comparesBeyondIdentifiers() || $this->right->comparesBeyondIdentifiers();
    }

    public function valuesCompared(): ValuesCompared
    {
        return $this->left->valuesCompared()->plus($this->right->valuesCompared());
    }

    public function paths(): array
    {
        return [...$this->left->paths(), ...$this->right->paths()];
    }

    public function exactCondition(bool $counted = false): ?DatabaseConditionInterface
    {
        $left = $this->left->exactCondition($counted);
        $right = $this->right->exactCondition($counted);

        return $left === null || $right === null ? null : new AnyOf($left, $right);
    }

    /**
     * Section 6.8: an or that holds a comparison evaluated in memory takes every resource for candidates.
     */
    public function candidateCondition(bool $counted = false): ?DatabaseConditionInterface
    {
        $left = $this->left->candidateCondition($counted);
        $right = $this->right->candidateCondition($counted);

        return $left === null || $right === null ? null : new AnyOf($left, $right);
    }
}
