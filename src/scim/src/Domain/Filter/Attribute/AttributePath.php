<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Attribute;

use Beffroi\Scim\Domain\Schema\SchemaInterface;
use function array_is_list;
use function is_array;
use function is_string;
use function strcasecmp;

/**
 * RFC 7644 §3.4.2.2, Figure 1, attrPath, resolved (P-21): an attribute of the base schema or of an extension, and one
 * of its sub-attributes. A path inside a value path reads a value of its parent; the database knows it by the same
 * name as the path outside it.
 */
final readonly class AttributePath
{
    public function __construct(
        public ?SchemaInterface $extension,
        public AttributeDefinition $attribute,
        public ?AttributeDefinition $subAttribute = null,
        public bool $insideAValuePath = false,
    ) {
    }

    /**
     * The attribute notation of RFC 7644 §3.10, the URN of an extension leading its attributes.
     */
    public function name(): string
    {
        $name = $this->subAttribute === null ? $this->attribute->name : $this->attribute->name . '.' . $this->subAttribute->name;

        return $this->extension === null ? $name : $this->extension->urn() . ':' . $name;
    }

    /**
     * The values one resource holds at this path at most: one inside a value path, which reads one value of its
     * parent at a time; null for the memberships, which the database counts.
     */
    public function mostValues(): ?int
    {
        return $this->insideAValuePath ? 1 : $this->attribute->mostValues;
    }

    public function leaf(): AttributeDefinition
    {
        return $this->subAttribute ?? $this->attribute;
    }

    public function outsideAValuePath(): self
    {
        return new self($this->extension, $this->attribute, $this->subAttribute);
    }

    public function within(AttributeDefinition $subAttribute): self
    {
        return new self($this->extension, $this->attribute, $subAttribute, true);
    }

    /**
     * The values the path reads, none of them null: a multi-valued attribute gives each of its values, a
     * sub-attribute its value in each value of its parent.
     *
     * @param array<array-key, mixed> $object a resource, or a value of the parent of a path inside a value path
     *
     * @return list<mixed>
     */
    public function values(array $object): array
    {
        if ($this->insideAValuePath) {
            return self::spread(self::member($object, $this->leaf()->name));
        }
        $attribute = self::member($this->container($object), $this->attribute->name);
        if ($this->subAttribute === null) {
            return self::spread($attribute);
        }
        $values = [];
        foreach (self::nodesOf($attribute) as $node) {
            foreach (self::spread(self::member($node, $this->subAttribute->name)) as $value) {
                $values[] = $value;
            }
        }

        return $values;
    }

    /**
     * The values of the complex attribute the path names, each an object.
     *
     * @param array<array-key, mixed> $object
     *
     * @return list<array<array-key, mixed>>
     */
    public function nodes(array $object): array
    {
        return self::nodesOf(self::member($this->container($object), $this->attribute->name));
    }

    /**
     * RFC 7644 §3.4.2.2, Table 3, pr: the values that are neither null nor empty, a string empty when it holds no
     * character, and a complex value present when it holds one, every value read whatever the first ones are.
     *
     * @param array<array-key, mixed> $object
     */
    public function presentValues(array $object): int
    {
        $present = 0;
        foreach ($this->values($object) as $value) {
            $present += self::isPresent($value) ? 1 : 0;
        }

        return $present;
    }

    private static function isPresent(mixed $value): bool
    {
        if (! is_array($value)) {
            return $value !== null && $value !== '';
        }
        $present = false;
        foreach ($value as $member) {
            $present = self::isPresent($member) || $present;
        }

        return $present;
    }

    /**
     * @param array<array-key, mixed> $object
     *
     * @return array<array-key, mixed>
     */
    private function container(array $object): array
    {
        if ($this->extension === null) {
            return $object;
        }
        $container = self::member($object, $this->extension->urn());

        return is_array($container) ? $container : [];
    }

    /**
     * RFC 7643 §2.1: names are read without case.
     *
     * @param array<array-key, mixed> $object
     */
    private static function member(array $object, string $name): mixed
    {
        foreach ($object as $key => $value) {
            if (is_string($key) && strcasecmp($key, $name) === 0) {
                return $value;
            }
        }

        return null;
    }

    /**
     * @return list<mixed>
     */
    private static function spread(mixed $value): array
    {
        if ($value === null) {
            return [];
        }
        if (! is_array($value) || ! array_is_list($value)) {
            return [$value];
        }
        $values = [];
        foreach ($value as $element) {
            if ($element !== null) {
                $values[] = $element;
            }
        }

        return $values;
    }

    /**
     * @return list<array<array-key, mixed>>
     */
    private static function nodesOf(mixed $attribute): array
    {
        $nodes = [];
        foreach (self::spread($attribute) as $node) {
            if (is_array($node)) {
                $nodes[] = $node;
            }
        }

        return $nodes;
    }
}
