<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use Beffroi\Scim\Domain\Filter\Attribute\AttributeDefinition;
use Beffroi\Scim\Domain\Filter\Value\CaseInsensitiveStringType;
use Beffroi\Scim\Domain\Resource\ResourceTypeInterface;
use Beffroi\Scim\Domain\Schema\SchemaInterface;

/**
 * A resource type whose extension has a URN that begins with the URN of its base schema, then ":ext", and whose base
 * schema defines a complex attribute "ext": a name under the URN of the extension could be read as that attribute.
 */
final readonly class NestedUrns implements ResourceTypeInterface
{
    public const string BASE = 'urn:example:params:scim:schemas:Thing';

    public const string EXTENSION = 'urn:example:params:scim:schemas:Thing:ext';

    public function name(): string
    {
        return 'Thing';
    }

    public function schema(): SchemaInterface
    {
        return new NamedSchema(self::BASE);
    }

    public function extensions(): array
    {
        return [new NamedSchema(self::EXTENSION)];
    }

    public function attributes(SchemaInterface $schema): array
    {
        $caseless = new CaseInsensitiveStringType();

        return (
            $schema->urn() === self::BASE
                ? [AttributeDefinition::complex('ext', [AttributeDefinition::singular('colour', $caseless)], false)]
                : [AttributeDefinition::singular('colour', $caseless)]
        );
    }

    public function isAPerson(): bool
    {
        return false;
    }
}
