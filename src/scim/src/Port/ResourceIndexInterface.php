<?php

declare(strict_types=1);

namespace Beffroi\Scim\Port;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use Beffroi\Scim\Domain\Resource\ResourceTypeInterface;

/**
 * spec/scim.md section 6.8: what the database answers of a filter, on the resources of the directory that asks and
 * never a deleted one (P-2, P-15). An index compares the equality form of each value
 * (ComparableInterface::equalityForm()), a column kept in clear the value itself, as the memory compares them, so
 * that a filter has one answer whichever serves it; nothing else of a filter reaches the database (P-12), and an
 * adapter given an attribute it does not answer has met a defect, which it throws as a LogicException.
 */
interface ResourceIndexInterface
{
    /**
     * @param string                          $directory the name the deployment declares the directory under
     * @param DatabaseConditionInterface|null $condition null for every resource of the directory
     */
    public function count(string $directory, ResourceTypeInterface $type, ?DatabaseConditionInterface $condition): int;

    /**
     * Section 7: the values of an attribute no bound holds, the memberships of the persons or the members of the groups,
     * across the resources that meet the condition.
     *
     * @param string                          $directory the name the deployment declares the directory under
     * @param DatabaseConditionInterface|null $condition null for every resource of the directory
     */
    public function countValues(string $directory, ResourceTypeInterface $type, ?DatabaseConditionInterface $condition, AttributePath $attribute): int;

    /**
     * @param string $directory the name the deployment declares the directory under
     *
     * @return list<string> the "id" of each, in the order of their creation (section 6.9)
     */
    public function page(string $directory, ResourceTypeInterface $type, DatabaseConditionInterface $condition, int $offset, int $limit): array;
}
