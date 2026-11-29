<?php

declare(strict_types=1);

namespace Beffroi\Scim\Application\Filter;

/**
 * The resources of a directory a filter matches, in the order of their creation (spec/scim.md section 6.9).
 */
interface FilteredResourcesInterface
{
    public function total(): int;

    /**
     * @return list<string> the "id" of each resource of the page
     */
    public function page(int $offset, int $limit): array;

    /**
     * P-11: the "id" of each person the filter matched on more than an identifier, whatever page is read.
     *
     * @return list<string>
     */
    public function acts(): array;
}
