<?php

declare(strict_types=1);

namespace Beffroi\Scim\Bridge\InMemory;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\ComparisonOperator;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionVisitorInterface;
use Beffroi\Scim\Domain\Filter\Value\ComparableInterface;
use function in_array;

/**
 * Whether a resource meets a condition, as an index that holds the equality form of each of its values and the
 * columns kept in clear answer it.
 *
 * @implements DatabaseConditionVisitorInterface<bool>
 */
final readonly class MeetsTheCondition implements DatabaseConditionVisitorInterface
{
    /**
     * @param array<array-key, mixed> $representation
     */
    public function __construct(
        private array $representation,
    ) {
    }

    public function comparison(AttributePath $path, ComparisonOperator $operator, ComparableInterface $operand): bool
    {
        $kind = $path->leaf()->kind();
        $indexed = [];
        $holds = false;
        foreach ($path->values($this->representation) as $value) {
            $comparable = $kind->value($value);
            if ($comparable instanceof ComparableInterface) {
                $holds = $operator !== ComparisonOperator::Equal && $operator->holds($comparable, $operand) || $holds;
                $indexed[] = $comparable->equalityForm();
            }
        }

        return $operator === ComparisonOperator::Equal ? in_array($operand->equalityForm(), $indexed, true) : $holds;
    }

    public function presence(AttributePath $path): bool
    {
        return $path->presentValues($this->representation) > 0;
    }

    public function nothing(): bool
    {
        return false;
    }

    public function allOf(DatabaseConditionInterface $left, DatabaseConditionInterface $right): bool
    {
        return $left->accept($this) && $right->accept($this);
    }

    public function anyOf(DatabaseConditionInterface $left, DatabaseConditionInterface $right): bool
    {
        return $left->accept($this) || $right->accept($this);
    }

    public function noneOf(DatabaseConditionInterface $condition): bool
    {
        return ! $condition->accept($this);
    }
}
