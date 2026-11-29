<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Resource;

use Beffroi\Scim\Domain\Filter\Attribute\AttributeDefinition;
use Beffroi\Scim\Domain\Schema\SchemaInterface;

/**
 * RFC 7643 §6: a resource type the provider serves, its base schema and its extensions.
 */
interface ResourceTypeInterface
{
    /**
     * Its "name", the "meta.resourceType" of its resources (RFC 7643 §3.1).
     */
    public function name(): string;

    public function schema(): SchemaInterface;

    /**
     * @return list<SchemaInterface>
     */
    public function extensions(): array;

    /**
     * @return list<AttributeDefinition> the attributes of one of its schemas, the common attributes of RFC 7643 §3.1
     *                                   among those of the base schema
     */
    public function attributes(SchemaInterface $schema): array;

    /**
     * P-11: whether a resource of it is a person, whom reading is an act.
     */
    public function isAPerson(): bool;
}
