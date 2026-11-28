<?php

declare(strict_types=1);

namespace Beffroi\Scim\Application\Filter;

use Beffroi\Scim\Domain\Filter\FilterParser;
use Beffroi\Scim\Domain\Filter\FilterRefusal;
use Beffroi\Scim\Domain\Filter\Representation;
use Beffroi\Scim\Domain\Resource\ResourceTypeInterface;
use Beffroi\Scim\Exception\LogicException;
use Beffroi\Scim\Exception\ScimRefusedException;
use Beffroi\Scim\Port\ResourceCandidatesInterface;
use Beffroi\Scim\Port\ResourceIndexInterface;

/**
 * P-12, spec/scim.md section 6.8: a filter read within its bounds, then answered by the database when it answers
 * each of its comparisons, and otherwise evaluated in memory on candidates counted before one is opened, opened one
 * at a time, past the bound of section 7 tooMany (RFC 7644 §3.4.2.1).
 */
final readonly class ResourceFilter
{
    public const int CANDIDATES = 1000;

    public const int ACTS = 1000;

    public const int VALUES_COMPARED = 200_000;

    public const string TOO_MANY_CANDIDATES = 'A filter evaluated in memory opens 1 000 resources at most (RFC 7644 §3.4.2.1, spec/scim.md section 7).';

    public const string TOO_MANY_ACTS = 'A filter that compares anything beyond an identifier matches 1 000 persons at most (spec/scim.md P-11, section 7).';

    public const string TOO_MANY_VALUES = 'A filter evaluated in memory compares 200 000 values at most, its candidates times the values each of its comparisons reads (spec/scim.md section 7).';

    public function __construct(
        private ResourceIndexInterface $index,
        private ResourceCandidatesInterface $candidates,
    ) {
    }

    /**
     * @param string $directory the name the deployment declares the directory under
     *
     * @throws ScimRefusedException invalidFilter or tooMany
     * @throws LogicException       when a candidate holds a value of another type than its attribute
     */
    public function filter(string $directory, ResourceTypeInterface $type, string $filter): FilteredResourcesInterface
    {
        $parsed = FilterParser::parse($filter, $type);
        $acts = $type->isAPerson() && $parsed->comparesBeyondIdentifiers();
        $exact = $parsed->exactCondition();
        if ($exact !== null) {
            $total = $this->index->count($directory, $type, $exact);
            if (! $acts) {
                return new AnsweredByTheDatabase($this->index, $directory, $type, $exact, $total);
            }
            if ($total > self::ACTS) {
                throw FilterRefusal::tooMany(self::TOO_MANY_ACTS);
            }

            return new MatchedResources($this->index->page($directory, $type, $exact, 0, $total), true);
        }
        $candidates = $parsed->candidateCondition();
        $count = $this->index->count($directory, $type, $candidates);
        if ($count > self::CANDIDATES) {
            throw FilterRefusal::tooMany(self::TOO_MANY_CANDIDATES);
        }
        // Counted before a candidate is opened: a budget spent while comparing would tell, by its refusal, what the
        // values it compared are not, and no act would say so.
        $values = $parsed->valuesCompared();
        if (($count * $values) > self::VALUES_COMPARED) {
            throw FilterRefusal::tooMany(self::TOO_MANY_VALUES);
        }
        $matched = [];
        $opened = 0;
        foreach ($this->candidates->open($directory, $type, $candidates) as $candidate) {
            // A resource created between the count and the reading is no reason to go past either bound.
            ++$opened;
            if ($opened > self::CANDIDATES) {
                throw FilterRefusal::tooMany(self::TOO_MANY_CANDIDATES);
            }
            if (($opened * $values) > self::VALUES_COMPARED) {
                throw FilterRefusal::tooMany(self::TOO_MANY_VALUES);
            }
            if ($parsed->matches(new Representation($candidate->representation))) {
                $matched[] = $candidate->id;
            }
        }

        return new MatchedResources($matched, $acts);
    }
}
