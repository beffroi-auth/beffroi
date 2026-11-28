<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use Beffroi\Scim\Exception\LogicException;

/**
 * A filter of RFC 7644 §3.4.2.2 read, typed, evaluated on one resource at a time and planned (spec/scim.md section
 * 6.8).
 */
interface FilterInterface
{
    /**
     * @throws LogicException when the resource holds a value of another type than its attribute
     */
    public function matches(Representation $resource): bool;

    /**
     * P-11: whether it compares anything but id, externalId or userName by eq or pr, which makes each person it
     * matches an act.
     */
    public function comparesBeyondIdentifiers(): bool;

    /**
     * Section 7: the values it compares on one resource at most, each comparison counting the values its attribute
     * holds at most, so that what an evaluation in memory costs is counted before a candidate is opened.
     */
    public function valuesCompared(): int;

    /**
     * The condition the database answers in its place, or null when it holds a comparison the database does not
     * answer.
     */
    public function exactCondition(): ?DatabaseConditionInterface;

    /**
     * A condition the database answers that every resource it matches meets, or null when none is: then every
     * resource of the directory is a candidate.
     */
    public function candidateCondition(): ?DatabaseConditionInterface;
}
