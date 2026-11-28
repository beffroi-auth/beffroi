<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Resource;

use Beffroi\Scim\Domain\Filter\Attribute\AttributeDefinition;
use Beffroi\Scim\Domain\Filter\ComparisonOperator;
use Beffroi\Scim\Domain\Filter\Value\CaseExactStringType;
use Beffroi\Scim\Domain\Filter\Value\CaseInsensitiveStringType;
use Beffroi\Scim\Domain\Filter\Value\DateTimeType;

/**
 * RFC 7643 §3 and §3.1: the attributes of every resource, with what the database answers of them (spec/scim.md
 * section 6.8).
 */
final readonly class CommonAttributes
{
    /**
     * @return list<AttributeDefinition>
     */
    public static function definitions(): array
    {
        $exact = new CaseExactStringType();
        $dateTime = new DateTimeType();
        $inTime = [
            ComparisonOperator::Equal,
            ComparisonOperator::NotEqual,
            ComparisonOperator::GreaterThan,
            ComparisonOperator::GreaterThanOrEqual,
            ComparisonOperator::LessThan,
            ComparisonOperator::LessThanOrEqual,
        ];

        return [
            AttributeDefinition::singular('id', $exact)->identifying()->answeredByTheDatabase([ComparisonOperator::Equal], true),
            AttributeDefinition::singular('externalId', $exact)->identifying()->answeredByTheDatabase([ComparisonOperator::Equal], true),
            AttributeDefinition::complex(
                'meta',
                [
                    AttributeDefinition::singular('resourceType', $exact),
                    AttributeDefinition::singular('created', $dateTime)->answeredByTheDatabase($inTime, true),
                    AttributeDefinition::singular('lastModified', $dateTime)->answeredByTheDatabase($inTime, true),
                    AttributeDefinition::singular('location', $exact),
                    AttributeDefinition::singular('version', $exact),
                ],
                false,
            ),
            AttributeDefinition::multiValued('schemas', new CaseInsensitiveStringType()),
        ];
    }
}
