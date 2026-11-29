<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Database;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\ComparisonOperator;
use Beffroi\Scim\Domain\Filter\Value\ComparableInterface;

/**
 * What answers a condition: an index compares the equality form of each value (ComparableInterface::equalityForm()),
 * the form the memory compares, so that a filter has one answer whichever of the two serves it (section 6.8). A
 * comparison on a resource that holds no value of its attribute is false, never unknown, so that noneOf() keeps that
 * resource as the memory keeps it.
 *
 * @template T
 */
interface DatabaseConditionVisitorInterface
{
    /**
     * @return T
     */
    public function comparison(AttributePath $path, ComparisonOperator $operator, ComparableInterface $operand): mixed;

    /**
     * RFC 7644 §3.4.2.2, Table 3: a value that is neither null, nor an empty string, nor an empty list.
     *
     * @return T
     */
    public function presence(AttributePath $path): mixed;

    /**
     * A comparison to a value the attribute cannot hold.
     *
     * @return T
     */
    public function nothing(): mixed;

    /**
     * @return T
     */
    public function allOf(DatabaseConditionInterface $left, DatabaseConditionInterface $right): mixed;

    /**
     * @return T
     */
    public function anyOf(DatabaseConditionInterface $left, DatabaseConditionInterface $right): mixed;

    /**
     * @return T
     */
    public function noneOf(DatabaseConditionInterface $condition): mixed;
}
