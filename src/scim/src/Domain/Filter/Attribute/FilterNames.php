<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Attribute;

use Beffroi\Scim\Domain\Filter\FilterRefusal;
use Beffroi\Scim\Domain\Name\SchemaUrns;
use Beffroi\Scim\Domain\Resource\ResourceTypeInterface;
use Beffroi\Scim\Domain\Schema\SchemaInterface;
use Beffroi\Scim\Exception\ScimRefusedException;
use function array_find;
use function preg_match;
use function str_starts_with;
use function strtolower;

/**
 * P-21 for a filter: a name is an attrPath of RFC 7644 §3.4.2.2, Figure 1, folded by ASCII alone, its URN prefix
 * resolved against the schemas of the endpoint the longest first, then held to the attribute it names. Its patterns
 * take ASCII letters alone, so that no byte outside US-ASCII is ever a name.
 */
final readonly class FilterNames
{
    public const string NOT_A_NAME = 'A filter names an attribute by the attrPath of RFC 7644 §3.4.2.2, Figure 1, in US-ASCII.';

    public const string UNKNOWN = 'A filter names an attribute the schemas of its endpoint do not define (spec/scim.md section 6.8).';

    public const string PASSWORD = 'The password is never a filter attribute (RFC 7643 §7, spec/scim.md P-8).';

    public const string NOT_KEPT = 'A filter names an attribute the provider does not keep (spec/scim.md sections 6.4, 6.5).';

    private const string URN = 'urn:';

    /**
     * ATTRNAME *1subAttr, folded; the ATTRNAME of a filter holds no "$" (P-21).
     */
    private const string PATH = '/^([a-z][a-z0-9_-]*)(?:\.([a-z][a-z0-9_-]*))?$/D';

    private const string ATTRIBUTE_NAME = '/^[a-z][a-z0-9_-]*$/D';

    /**
     * RFC 7644 §3.10: a name without a URN is an attribute of the base schema, or else of an extension, which a
     * client « SHOULD fully qualify ».
     *
     * @throws ScimRefusedException invalidFilter
     */
    public static function resolve(string $name, ResourceTypeInterface $type): AttributePath
    {
        $folded = strtolower($name);
        if (! str_starts_with($folded, self::URN)) {
            return self::path($folded, $type, [$type->schema(), ...$type->extensions()]);
        }
        $prefixed = new SchemaUrns([$type->schema(), ...$type->extensions()])->split($folded);
        if ($prefixed === null || $prefixed[1] === null) {
            throw FilterRefusal::invalid(self::UNKNOWN);
        }

        return self::path($prefixed[1], $type, [$prefixed[0]]);
    }

    /**
     * RFC 7644 §3.4.2.2, Table 5: inside a value path, a name is a sub-attribute of its parent.
     *
     * @throws ScimRefusedException invalidFilter
     */
    public static function resolveWithin(string $name, AttributePath $parent): AttributePath
    {
        $folded = strtolower($name);
        if (preg_match(self::ATTRIBUTE_NAME, $folded) !== 1) {
            throw FilterRefusal::invalid(self::NOT_A_NAME);
        }

        return $parent->within(self::held($parent->attribute->subAttribute($folded)));
    }

    /**
     * @param non-empty-list<SchemaInterface> $schemas where the attribute is looked for, in this order
     *
     * @throws ScimRefusedException
     */
    private static function path(string $folded, ResourceTypeInterface $type, array $schemas): AttributePath
    {
        if (preg_match(self::PATH, $folded, $parts) !== 1) {
            throw FilterRefusal::invalid(self::NOT_A_NAME);
        }
        foreach ($schemas as $schema) {
            $attribute = array_find(
                $type->attributes($schema),
                static fn (AttributeDefinition $attribute): bool => strtolower($attribute->name) === $parts[1],
            );
            if ($attribute !== null) {
                $held = self::held($attribute);
                $extension = $schema->urn() === $type->schema()->urn() ? null : $schema;

                return new AttributePath($extension, $held, isset($parts[2]) ? self::held($held->subAttribute($parts[2])) : null);
            }
        }

        throw FilterRefusal::invalid(self::UNKNOWN);
    }

    /**
     * @throws ScimRefusedException
     */
    private static function held(?AttributeDefinition $attribute): AttributeDefinition
    {
        if ($attribute === null) {
            throw FilterRefusal::invalid(self::UNKNOWN);
        }
        if ($attribute->refusal !== null) {
            throw FilterRefusal::invalid($attribute->refusal);
        }

        return $attribute;
    }
}
