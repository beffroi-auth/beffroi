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

    public function matches(Representation $resource): bool
    {
        return $this->left->matches($resource) || $this->right->matches($resource);
    }

    public function comparesBeyondIdentifiers(): bool
    {
        return $this->left->comparesBeyondIdentifiers() || $this->right->comparesBeyondIdentifiers();
    }

    public function valuesCompared(): int
    {
        return $this->left->valuesCompared() + $this->right->valuesCompared();
    }

    public function exactCondition(): ?DatabaseConditionInterface
    {
        $left = $this->left->exactCondition();
        $right = $this->right->exactCondition();

        return $left === null || $right === null ? null : new AnyOf($left, $right);
    }

    /**
     * Section 6.8: an or that holds a comparison evaluated in memory takes every resource for candidates.
     */
    public function candidateCondition(): ?DatabaseConditionInterface
    {
        $left = $this->left->candidateCondition();
        $right = $this->right->candidateCondition();

        return $left === null || $right === null ? null : new AnyOf($left, $right);
    }
}
