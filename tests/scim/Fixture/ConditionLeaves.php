<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\ComparisonOperator;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionVisitorInterface;
use Beffroi\Scim\Domain\Filter\Value\ComparableInterface;

/**
 * What a condition asks of the database, one line per comparison: its attribute and its operator.
 *
 * @implements DatabaseConditionVisitorInterface<list<string>>
 */
final readonly class ConditionLeaves implements DatabaseConditionVisitorInterface
{
    public function comparison(AttributePath $path, ComparisonOperator $operator, ComparableInterface $operand): array
    {
        return [$path->name() . ' ' . $operator->value];
    }

    public function presence(AttributePath $path): array
    {
        return [$path->name() . ' pr'];
    }

    public function nothing(): array
    {
        return ['nothing'];
    }

    public function allOf(DatabaseConditionInterface $left, DatabaseConditionInterface $right): array
    {
        return [...$left->accept($this), ...$right->accept($this)];
    }

    public function anyOf(DatabaseConditionInterface $left, DatabaseConditionInterface $right): array
    {
        return [...$left->accept($this), ...$right->accept($this)];
    }

    public function noneOf(DatabaseConditionInterface $condition): array
    {
        return $condition->accept($this);
    }
}
