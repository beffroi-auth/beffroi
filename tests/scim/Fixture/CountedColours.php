<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use Beffroi\Scim\Domain\Filter\Attribute\AttributeDefinition;
use Beffroi\Scim\Domain\Filter\Literal;
use Beffroi\Scim\Domain\Filter\Value\CaseInsensitiveStringType;
use Beffroi\Scim\Domain\Filter\Value\ComparableInterface;
use Beffroi\Scim\Domain\Filter\Value\SubstringKindInterface;
use Beffroi\Scim\Domain\Resource\ResourceTypeInterface;
use Beffroi\Scim\Domain\Schema\SchemaInterface;

/**
 * A resource type of one multi-valued attribute, "colours", whose kind counts the values of a resource it reads.
 */
final class CountedColours implements ResourceTypeInterface, SubstringKindInterface
{
    public int $valuesRead = 0;

    public function name(): string
    {
        return 'Palette';
    }

    public function schema(): SchemaInterface
    {
        return new NamedSchema('urn:example:params:scim:schemas:Palette');
    }

    public function extensions(): array
    {
        return [];
    }

    public function attributes(SchemaInterface $schema): array
    {
        return [AttributeDefinition::multiValued('colours', $this)];
    }

    public function isAPerson(): bool
    {
        return false;
    }

    public function operand(Literal $literal): ComparableInterface
    {
        return new CaseInsensitiveStringType()->operand($literal);
    }

    public function value(mixed $value): ComparableInterface
    {
        ++$this->valuesRead;

        return new CaseInsensitiveStringType()->value($value);
    }
}
