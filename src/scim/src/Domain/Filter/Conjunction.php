<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Database\AllOf;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;

/**
 * RFC 7644 §3.4.2.2, Table 4, and.
 */
final readonly class Conjunction implements FilterInterface
{
    public function __construct(
        private FilterInterface $left,
        private FilterInterface $right,
    ) {
    }

    public function matches(Representation $resource): bool
    {
        return $this->left->matches($resource) && $this->right->matches($resource);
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

        return $left === null || $right === null ? null : new AllOf($left, $right);
    }

    /**
     * Section 6.8: an and is answered on the candidates of the side the database answers.
     */
    public function candidateCondition(): ?DatabaseConditionInterface
    {
        $left = $this->left->candidateCondition();
        $right = $this->right->candidateCondition();
        if ($left === null || $right === null) {
            return $left ?? $right;
        }

        return new AllOf($left, $right);
    }
}
