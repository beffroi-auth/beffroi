<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Resource;

use Beffroi\Scim\Domain\Filter\Attribute\AttributeDefinition;
use Beffroi\Scim\Domain\Filter\Attribute\FilterNames;
use Beffroi\Scim\Domain\Filter\ComparisonOperator;
use Beffroi\Scim\Domain\Filter\Value\CaseInsensitiveStringType;
use Beffroi\Scim\Domain\Schema\GroupSchema;
use Beffroi\Scim\Domain\Schema\SchemaInterface;

/**
 * RFC 7643 §4.2, the characteristics of §8.7.1, and what the database answers of them (spec/scim.md sections 6.5,
 * 6.8). A group is no person: reading one is no act (P-11).
 */
final readonly class GroupResourceType implements ResourceTypeInterface
{
    public const string NAME = 'Group';

    /**
     * Section 7: the members an answer carries, past which a group is read without them (section 6.5).
     */
    public const int MEMBERS_OF_AN_ANSWER = 10_000;

    /**
     * @var list<AttributeDefinition>
     */
    private array $group;

    public function __construct()
    {
        $caseless = new CaseInsensitiveStringType();
        $this->group = [
            ...CommonAttributes::definitions(),
            AttributeDefinition::singular('displayName', $caseless)->answeredByTheDatabase([ComparisonOperator::Equal], true),
            AttributeDefinition::complex(
                'members',
                [
                    AttributeDefinition::singular('value', $caseless)->answeredByTheDatabase([ComparisonOperator::Equal], false),
                    AttributeDefinition::singular('type', $caseless),
                    AttributeDefinition::refused('display', FilterNames::NOT_KEPT),
                ],
                true,
            )->holdingAtMost(self::MEMBERS_OF_AN_ANSWER),
        ];
    }

    public function name(): string
    {
        return self::NAME;
    }

    public function schema(): SchemaInterface
    {
        return new GroupSchema();
    }

    public function extensions(): array
    {
        return [];
    }

    public function attributes(SchemaInterface $schema): array
    {
        return $schema->urn() === GroupSchema::URN ? $this->group : [];
    }

    public function isAPerson(): bool
    {
        return false;
    }
}
