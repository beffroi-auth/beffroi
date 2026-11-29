<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;

/**
 * A filter of RFC 7644 §3.4.2.2 read, typed, evaluated on one resource at a time and planned (spec/scim.md section
 * 6.8).
 */
interface FilterInterface
{
    public function matches(Representation $resource): bool;

    /**
     * P-11: whether it compares anything but id, externalId or userName by eq or pr, which makes each person it
     * matches an act.
     */
    public function comparesBeyondIdentifiers(): bool;

    /**
     * Section 7: the values it compares on one resource at most, so that what an evaluation in memory costs is counted
     * before a candidate is opened.
     */
    public function valuesCompared(): ValuesCompared;

    /**
     * @return list<AttributePath> the attributes it reads, by the names the database knows them under
     */
    public function paths(): array;

    /**
     * The condition the database answers in its place, or null when it holds a comparison the database does not
     * answer.
     *
     * @param bool $counted whether it is the condition a bound is counted on, which no personal value decides (P-11):
     *                      null as soon as it holds a comparison on one
     */
    public function exactCondition(bool $counted = false): ?DatabaseConditionInterface;

    /**
     * A condition the database answers that every resource it matches meets, or null when none is: then every
     * resource of the directory is a candidate.
     *
     * @param bool $counted whether it is the condition a bound is counted on, made of the comparisons on attributes
     *                      kept in clear and on identifiers alone, never of one on a personal value (P-11)
     */
    public function candidateCondition(bool $counted = false): ?DatabaseConditionInterface;
}
