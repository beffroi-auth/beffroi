<?php

declare(strict_types=1);

namespace Beffroi\Scim\Application\Filter;

use Beffroi\Scim\Domain\Filter\FilterInterface;
use Beffroi\Scim\Domain\Filter\FilterParser;
use Beffroi\Scim\Domain\Filter\FilterRefusal;
use Beffroi\Scim\Domain\Filter\Representation;
use Beffroi\Scim\Domain\Filter\ValuesCompared;
use Beffroi\Scim\Domain\Resource\ResourceTypeInterface;
use Beffroi\Scim\Exception\ScimRefusedException;
use Beffroi\Scim\Port\ResourceCandidatesInterface;
use Beffroi\Scim\Port\ResourceIndexInterface;
use function count;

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
     */
    public function filter(string $directory, ResourceTypeInterface $type, string $filter): FilteredResourcesInterface
    {
        $parsed = FilterParser::parse($filter, $type);
        $acts = $type->isAPerson() && $parsed->comparesBeyondIdentifiers();
        $exact = $parsed->exactCondition();
        if ($exact !== null && ! $acts) {
            return new AnsweredByTheDatabase($this->index, $directory, $type, $exact, $this->index->count($directory, $type, $exact));
        }
        // P-11: every bound is counted on what the database keeps in clear and on the identifiers, never on a personal
        // value, so that a refusal tells nothing of one.
        $counted = $parsed->candidateCondition(true);
        $resources = $this->index->count($directory, $type, $counted);
        if ($acts && $resources > self::ACTS) {
            throw FilterRefusal::tooMany(self::TOO_MANY_ACTS);
        }
        if ($exact !== null) {
            return new MatchedResources($this->index->page($directory, $type, $exact, 0, self::ACTS), true);
        }
        if ($resources > self::CANDIDATES) {
            throw FilterRefusal::tooMany(self::TOO_MANY_CANDIDATES);
        }
        // Counted before a candidate is opened: a budget spent while comparing would tell, by its refusal, what the
        // values it compared are not, and no act would say so.
        $values = $parsed->valuesCompared();
        $memberships = 0;
        $compared = $resources * $values->perResource;
        foreach ($values->perValue as [$attribute, $comparisons]) {
            $held = $this->index->countValues($directory, $type, $counted, $attribute);
            $memberships += $held;
            $compared += $held * $comparisons;
        }
        if ($compared > self::VALUES_COMPARED) {
            throw FilterRefusal::tooMany(self::TOO_MANY_VALUES);
        }

        return new MatchedResources($this->evaluated($directory, $type, $parsed, $acts, $values, $memberships), $acts);
    }

    /**
     * @return list<string>
     *
     * @throws ScimRefusedException tooMany
     */
    private function evaluated(
        string $directory,
        ResourceTypeInterface $type,
        FilterInterface $parsed,
        bool $acts,
        ValuesCompared $values,
        int $memberships,
    ): array {
        $matched = [];
        $opened = 0;
        $read = 0;
        foreach ($this->candidates->open($directory, $type, $parsed->candidateCondition(), $parsed->paths()) as $candidate) {
            // A resource or a membership written between the count and the reading is no reason to go past a bound.
            ++$opened;
            if ($acts && $opened > self::ACTS) {
                throw FilterRefusal::tooMany(self::TOO_MANY_ACTS);
            }
            if ($opened > self::CANDIDATES) {
                throw FilterRefusal::tooMany(self::TOO_MANY_CANDIDATES);
            }
            $representation = new Representation($candidate->representation);
            foreach ($values->perValue as [$attribute]) {
                $read += count($representation->nodes($attribute));
            }
            if (($opened * $values->perResource) > self::VALUES_COMPARED || $read > $memberships) {
                throw FilterRefusal::tooMany(self::TOO_MANY_VALUES);
            }
            if ($parsed->matches($representation)) {
                $matched[] = $candidate->id;
            }
        }

        return $matched;
    }
}
