<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use Beffroi\Scim\Bridge\InMemory\InMemoryResources;
use Beffroi\Scim\Domain\Filter\Candidate;
use Beffroi\Scim\Domain\Filter\Value\PrecisUsernames;
use Beffroi\Scim\Domain\Resource\GroupResourceType;
use Beffroi\Scim\Domain\Resource\UserResourceType;
use Beffroi\Scim\Domain\Schema\EnterpriseUserSchema;
use Beffroi\Scim\Domain\Schema\GroupSchema;
use Beffroi\Scim\Domain\Schema\UserSchema;

/**
 * The persons and the group of one directory, in the shape of the examples of RFC 7643 §8.
 */
final class ExampleDirectory
{
    public const string NAME = 'example';

    public const string BARBARA = '2819c223-7f76-453a-919d-413861904646';

    public const string JOHN = '7d2e5d4a-5f3b-4c4f-9d0e-1a2b3c4d5e6f';

    public const string KIM = 'c3f1a6b2-0f4e-4d8a-8b1c-9e7d6c5b4a39';

    public const string GROUP = 'e9e30dba-f08f-4109-8486-d5c6a331660a';

    public static function users(): UserResourceType
    {
        return new UserResourceType(new PrecisUsernames());
    }

    public static function resources(): InMemoryResources
    {
        $resources = new InMemoryResources();
        $users = self::users();
        foreach (self::persons() as $id => $person) {
            $resources->add(self::NAME, $users, new Candidate($id, $person));
        }
        $resources->add(
            self::NAME,
            new GroupResourceType(),
            new Candidate(self::GROUP, [
                'schemas' => [GroupSchema::URN],
                'id' => self::GROUP,
                'displayName' => 'Tour Guides',
                'members' => [['value' => self::BARBARA, 'type' => 'User']],
                'meta' => ['resourceType' => 'Group', 'created' => '2010-01-23T04:56:22Z', 'lastModified' => '2011-05-13T04:42:34Z'],
            ]),
        );

        return $resources;
    }

    /**
     * @return array<string, array<string, mixed>> by "id"
     */
    public static function persons(): array
    {
        return [
            self::BARBARA => [
                'schemas' => [UserSchema::URN, EnterpriseUserSchema::URN],
                'id' => self::BARBARA,
                'externalId' => '701984',
                'userName' => 'bjensen',
                'name' => ['formatted' => 'Ms. Barbara J Jensen, III', 'familyName' => "O'Malley", 'givenName' => 'Barbara'],
                'displayName' => 'Babs Jensen',
                'profileUrl' => 'https://login.example.com/bjensen',
                'title' => 'Tour Guide',
                'userType' => 'Employee',
                'active' => true,
                'emails' => [
                    ['value' => 'bjensen@example.com', 'type' => 'work', 'primary' => true],
                    ['value' => 'babs@jensen.org', 'type' => 'home'],
                ],
                'ims' => [['value' => 'someaimhandle', 'type' => 'aim']],
                'x509Certificates' => [['value' => 'TUlJRGNEQ0NBaUNnQXdJQkFnSUpBTkFNRQ']],
                'groups' => [['value' => self::GROUP, 'display' => 'Tour Guides', 'type' => 'direct']],
                'meta' => ['resourceType' => 'User', 'created' => '2010-01-23T04:56:22Z', 'lastModified' => '2011-05-13T04:42:34Z'],
                EnterpriseUserSchema::URN => ['department' => 'Tour Operations', 'manager' => ['value' => self::JOHN]],
            ],
            self::JOHN => [
                'schemas' => [UserSchema::URN],
                'id' => self::JOHN,
                'externalId' => '701985',
                'userName' => 'jsmith',
                'name' => ['familyName' => 'Smith', 'givenName' => 'John'],
                'userType' => 'Intern',
                'active' => false,
                'emails' => [['value' => 'John.Smith@Example.ORG', 'type' => 'work']],
                'ims' => [['value' => 'jsmith@foo.com', 'type' => 'xmpp']],
                'meta' => ['resourceType' => 'User', 'created' => '2012-03-01T10:00:00Z', 'lastModified' => '2013-07-14T08:30:00.25Z'],
            ],
            self::KIM => [
                'schemas' => [UserSchema::URN],
                'id' => self::KIM,
                'userName' => 'Kim',
                'displayName' => 'STRASSE',
                'title' => 'Directrice générale',
                'userType' => 'Employee',
                'active' => true,
                'meta' => ['resourceType' => 'User', 'created' => '2014-06-30T23:59:59.999Z', 'lastModified' => '2014-06-30T23:59:59.999Z'],
            ],
        ];
    }
}
