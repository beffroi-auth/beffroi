<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\Value\ComparableInterface;
use Beffroi\Scim\Exception\LogicException;
use function array_map;

/**
 * A resource opened for a filter, or a value of the complex attribute a value path filters: the values of each path
 * read and put in the form they compare by once, however many comparisons name it (spec/scim.md section 7), and
 * dropped with it before the next candidate is opened (P-12).
 */
final class Representation
{
    /**
     * @var array<string, list<ComparableInterface>> by path
     */
    private array $comparables = [];

    /**
     * @var array<string, list<self>> by path
     */
    private array $nodes = [];

    /**
     * @param array<array-key, mixed> $object
     */
    public function __construct(
        private readonly array $object,
    ) {
    }

    /**
     * @return list<mixed>
     */
    public function values(AttributePath $path): array
    {
        return $path->values($this->object);
    }

    /**
     * @return list<ComparableInterface>
     *
     * @throws LogicException when the resource holds a value of another type than its attribute
     */
    public function comparables(AttributePath $path): array
    {
        $kind = $path->leaf()->kind();

        return $this->comparables[self::key($path)] ??= array_map($kind->value(...), $path->values($this->object));
    }

    /**
     * @return list<self>
     */
    public function nodes(AttributePath $path): array
    {
        return $this->nodes[self::key($path)] ??= array_map(static fn (array $node): self => new self($node), $path->nodes($this->object));
    }

    public function isPresent(AttributePath $path): bool
    {
        return $path->isPresentIn($this->object);
    }

    private static function key(AttributePath $path): string
    {
        return ($path->insideAValuePath ? '[' : '') . $path->name();
    }
}
