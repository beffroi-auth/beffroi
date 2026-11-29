<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Resource;

use Beffroi\Scim\Domain\Filter\Attribute\AttributeDefinition;
use Beffroi\Scim\Domain\Filter\Attribute\FilterNames;
use Beffroi\Scim\Domain\Filter\ComparisonOperator;
use Beffroi\Scim\Domain\Filter\Value\AddressType;
use Beffroi\Scim\Domain\Filter\Value\BinaryType;
use Beffroi\Scim\Domain\Filter\Value\BooleanType;
use Beffroi\Scim\Domain\Filter\Value\CaseExactStringType;
use Beffroi\Scim\Domain\Filter\Value\CaseInsensitiveStringType;
use Beffroi\Scim\Domain\Filter\Value\UsernameFormInterface;
use Beffroi\Scim\Domain\Filter\Value\UsernameType;
use Beffroi\Scim\Domain\Filter\Value\ValueKindInterface;
use Beffroi\Scim\Domain\Schema\EnterpriseUserSchema;
use Beffroi\Scim\Domain\Schema\SchemaInterface;
use Beffroi\Scim\Domain\Schema\UserSchema;

/**
 * RFC 7643 §4.1 and §4.3, the characteristics of §8.7.1, and what the database answers of them (spec/scim.md
 * sections 6.3, 6.4, 6.8).
 */
final readonly class UserResourceType implements ResourceTypeInterface
{
    public const string NAME = 'User';

    /**
     * @var array<string, list<AttributeDefinition>> by the URN of their schema
     */
    private array $attributes;

    public function __construct(UsernameFormInterface $usernames)
    {
        $caseless = new CaseInsensitiveStringType();
        $reference = new CaseExactStringType();
        $boolean = new BooleanType();
        $address = new AddressType();
        $user = [
            ...CommonAttributes::definitions(),
            AttributeDefinition::singular('userName', new UsernameType($usernames))->identifying()->answeredByTheDatabase([ComparisonOperator::Equal], true),
            AttributeDefinition::complex(
                'name',
                [
                    AttributeDefinition::singular('formatted', $caseless),
                    AttributeDefinition::singular('familyName', $caseless),
                    AttributeDefinition::singular('givenName', $caseless),
                    AttributeDefinition::singular('middleName', $caseless),
                    AttributeDefinition::singular('honorificPrefix', $caseless),
                    AttributeDefinition::singular('honorificSuffix', $caseless),
                ],
                false,
            ),
            AttributeDefinition::singular('displayName', $caseless),
            AttributeDefinition::singular('nickName', $caseless),
            AttributeDefinition::singular('profileUrl', $reference),
            AttributeDefinition::singular('title', $caseless),
            AttributeDefinition::singular('userType', $caseless),
            AttributeDefinition::singular('preferredLanguage', $caseless),
            AttributeDefinition::singular('locale', $caseless),
            AttributeDefinition::singular('timezone', $caseless),
            AttributeDefinition::singular('active', $boolean)->answeredByTheDatabase([ComparisonOperator::Equal, ComparisonOperator::NotEqual], true),
            AttributeDefinition::refused('password', FilterNames::PASSWORD),
            self::typed(
                'emails',
                $address,
                AttributeDefinition::singular('value', $address)->answeredByTheDatabase([ComparisonOperator::Equal], false)->personal(),
            ),
            self::typed('phoneNumbers', $caseless),
            self::typed('ims', $caseless),
            self::typed('photos', $reference),
            AttributeDefinition::complex(
                'addresses',
                [
                    AttributeDefinition::singular('formatted', $caseless),
                    AttributeDefinition::singular('streetAddress', $caseless),
                    AttributeDefinition::singular('locality', $caseless),
                    AttributeDefinition::singular('region', $caseless),
                    AttributeDefinition::singular('postalCode', $caseless),
                    AttributeDefinition::singular('country', $caseless),
                    AttributeDefinition::singular('type', $caseless),
                    AttributeDefinition::singular('primary', $boolean),
                ],
                true,
            ),
            AttributeDefinition::complex(
                'groups',
                [
                    AttributeDefinition::singular('value', $caseless)->answeredByTheDatabase([ComparisonOperator::Equal], false)->personal(),
                    AttributeDefinition::singular('display', $caseless),
                    AttributeDefinition::singular('type', $caseless),
                ],
                true,
            )->countedByTheDatabase(),
            self::typed('entitlements', $caseless),
            self::typed('roles', $caseless),
            self::typed('x509Certificates', new BinaryType()),
        ];
        $enterpriseUser = [
            AttributeDefinition::singular('employeeNumber', $caseless),
            AttributeDefinition::singular('costCenter', $caseless),
            AttributeDefinition::singular('organization', $caseless),
            AttributeDefinition::singular('division', $caseless),
            AttributeDefinition::singular('department', $caseless),
            AttributeDefinition::complex(
                'manager',
                [
                    AttributeDefinition::singular('value', $caseless),
                    AttributeDefinition::refused('displayName', FilterNames::NOT_KEPT),
                ],
                false,
            ),
        ];
        $this->attributes = [UserSchema::URN => $user, EnterpriseUserSchema::URN => $enterpriseUser];
    }

    public function name(): string
    {
        return self::NAME;
    }

    public function schema(): SchemaInterface
    {
        return new UserSchema();
    }

    public function extensions(): array
    {
        return [new EnterpriseUserSchema()];
    }

    public function attributes(SchemaInterface $schema): array
    {
        return $this->attributes[$schema->urn()] ?? [];
    }

    public function isAPerson(): bool
    {
        return true;
    }

    /**
     * RFC 7643 §2.4: the sub-attributes of a multi-valued attribute that defines no others.
     *
     * @param AttributeDefinition|null $value its "value", when it is no plain one of its kind
     */
    private static function typed(string $name, ValueKindInterface $kind, ?AttributeDefinition $value = null): AttributeDefinition
    {
        $caseless = new CaseInsensitiveStringType();

        return AttributeDefinition::complex(
            $name,
            [
                $value ?? AttributeDefinition::singular('value', $kind),
                AttributeDefinition::singular('display', $caseless),
                AttributeDefinition::singular('type', $caseless),
                AttributeDefinition::singular('primary', new BooleanType()),
            ],
            true,
        );
    }
}
