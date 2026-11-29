<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use Beffroi\Scim\Bridge\InMemory\InMemoryResources;
use Beffroi\Scim\Domain\Filter\Candidate;
use Beffroi\Scim\Domain\Schema\UserSchema;
use function sprintf;

/**
 * Twenty-five persons created one second apart, one of whom holds an address a filter looks for.
 */
final class OracleDirectory
{
    public const string ADDRESS = 'victim@example.com';

    public static function holdingTheAddress(int $holder): InMemoryResources
    {
        $resources = new InMemoryResources();
        $users = ExampleDirectory::users();
        for ($person = 1; $person <= 25; ++$person) {
            $id = sprintf('00000000-0000-4000-8000-%012d', $person);
            $resources->add(ExampleDirectory::NAME, $users, new Candidate($id, [
                'schemas' => [UserSchema::URN],
                'id' => $id,
                'userName' => 'p' . $person,
                'active' => true,
                'emails' => [['value' => $person === $holder ? self::ADDRESS : sprintf('p%d@example.com', $person), 'type' => 'work']],
                'meta' => ['resourceType' => 'User', 'created' => sprintf('2020-01-01T00:00:%02dZ', $person), 'lastModified' => '2020-01-01T00:00:00Z'],
            ]));
        }

        return $resources;
    }
}
