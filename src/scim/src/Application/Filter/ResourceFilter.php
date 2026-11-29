<?php

declare(strict_types=1);

namespace Beffroi\Scim\Application\Filter;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use Beffroi\Scim\Domain\Filter\FilterInterface;
use Beffroi\Scim\Domain\Filter\FilterParser;
use Beffroi\Scim\Domain\Filter\FilterRefusal;
use Beffroi\Scim\Domain\Filter\Representation;
use Beffroi\Scim\Domain\Filter\Value\FoldingKindInterface;
use Beffroi\Scim\Domain\Filter\ValuesCompared;
use Beffroi\Scim\Domain\Resource\ResourceTypeInterface;
use Beffroi\Scim\Exception\ScimRefusedException;
use Beffroi\Scim\Port\ResourceCandidatesInterface;
use Beffroi\Scim\Port\ResourceIndexInterface;
use function array_values;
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

    public const int VALUES_COMPARED = 100_000;

    public const int BYTES_FOLDED = 4_194_304;

    public const string TOO_MANY_CANDIDATES = 'A filter evaluated in memory opens 1 000 resources at most (RFC 7644 §3.4.2.1, spec/scim.md section 7).';

    public const string TOO_MANY_ACTS = 'A filter that compares anything beyond an identifier matches 1 000 persons at most (spec/scim.md P-11, section 7).';

    public const string TOO_MANY_BYTES = 'A filter evaluated in memory folds 4 MiB of strings at most, counted on each candidate before one of its values is folded (spec/scim.md section 7).';

    public const string TOO_MANY_VALUES = 'A filter evaluated in memory compares 100 000 values at most, its candidates times the values each of its comparisons reads (spec/scim.md section 7).';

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
        // P-11: every bound is counted on what the database keeps in clear and on the identifiers, and the candidates
        // opened are those counted, never narrowed by a personal value, so that a refusal tells nothing of one.
        $counted = $parsed->candidateCondition();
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

        return new MatchedResources($this->evaluated($directory, $type, $parsed, $counted, $acts, $values, $memberships), $acts);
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
        ?DatabaseConditionInterface $counted,
        bool $acts,
        ValuesCompared $values,
        int $memberships,
    ): array {
        $matched = [];
        $opened = 0;
        $read = 0;
        $folded = 0;
        $folding = self::folding($parsed);
        // P-11: each person opened, whose record a refusal would otherwise read with no trace, is an act of it.
        $persons = [];
        foreach ($this->candidates->open($directory, $type, $counted, $parsed->paths()) as $candidate) {
            if ($type->isAPerson()) {
                $persons[] = $candidate->id;
            }
            // A resource or a membership written between the count and the reading is no reason to go past a bound.
            ++$opened;
            if ($acts && $opened > self::ACTS) {
                throw FilterRefusal::tooMany(self::TOO_MANY_ACTS, $persons);
            }
            if ($opened > self::CANDIDATES) {
                throw FilterRefusal::tooMany(self::TOO_MANY_CANDIDATES, $persons);
            }
            $representation = new Representation($candidate->representation);
            foreach ($values->perValue as [$attribute]) {
                $read += count($representation->nodes($attribute));
            }
            if (($opened * $values->perResource) > self::VALUES_COMPARED || $read > $memberships) {
                throw FilterRefusal::tooMany(self::TOO_MANY_VALUES, $persons);
            }
            // Counted before a value of the candidate is folded: what decides is the size of what is opened.
            foreach ($folding as $path) {
                $folded += $representation->bytes($path);
            }
            if ($folded > self::BYTES_FOLDED) {
                throw FilterRefusal::tooMany(self::TOO_MANY_BYTES, $persons);
            }
            if ($parsed->matches($representation)) {
                $matched[] = $candidate->id;
            }
        }

        return $matched;
    }

    /**
     * @return list<AttributePath> the attributes the filter reads whose values are folded, each once, as a candidate
     *                             folds each once
     */
    private static function folding(FilterInterface $parsed): array
    {
        $folding = [];
        foreach ($parsed->paths() as $path) {
            $leaf = $path->leaf();
            if (! $leaf->isComplex() && $leaf->refusal === null && $leaf->kind() instanceof FoldingKindInterface) {
                $folding[$path->name()] = $path;
            }
        }

        return array_values($folding);
    }
}
