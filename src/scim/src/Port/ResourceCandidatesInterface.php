<?php

declare(strict_types=1);

namespace Beffroi\Scim\Port;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\Candidate;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use Beffroi\Scim\Domain\Resource\ResourceTypeInterface;

/**
 * P-12: the resources a filter evaluates in memory, opened by the KMS one at a time as they are read, each dropped
 * before the next, on the resources of the directory that asks and never a deleted one (P-2, P-15). A candidate holds
 * of a multi-valued attribute no more values than the record keeps (section 7) and of its memberships those the
 * database counted (ResourceIndexInterface::countValues()); one that holds more memberships, written between the count
 * and the opening, is refused by the use case with tooMany.
 */
interface ResourceCandidatesInterface
{
    /**
     * @param string                          $directory the name the deployment declares the directory under
     * @param DatabaseConditionInterface|null $condition null for every resource of the directory
     * @param list<AttributePath>             $paths     the attributes the filter reads, the only ones a candidate needs
     *                                                   to hold, the password never among them (P-8)
     *
     * @return iterable<Candidate> in the order of their creation (section 6.9)
     */
    public function open(string $directory, ResourceTypeInterface $type, ?DatabaseConditionInterface $condition, array $paths): iterable;
}
