<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Database;

/**
 * What a filter asks of the database (spec/scim.md section 6.8): the comparisons it answers through an index or on a
 * column kept in clear, joined by and, or and not, and nothing else (P-12).
 */
interface DatabaseConditionInterface
{
    /**
     * @template T
     *
     * @param DatabaseConditionVisitorInterface<T> $visitor
     *
     * @return T
     */
    public function accept(DatabaseConditionVisitorInterface $visitor): mixed;
}
