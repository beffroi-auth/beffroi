<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use Beffroi\Scim\Bridge\InMemory\InMemoryResources;
use Beffroi\Scim\Domain\Filter\Candidate;
use Beffroi\Scim\Domain\Schema\UserSchema;
use function sprintf;

/**
 * A directory of persons who are each a member of as many groups as a test asks.
 */
final class Memberships
{
    public static function of(int $persons, int $groupsEach): InMemoryResources
    {
        $groups = [];
        for ($group = 1; $group <= $groupsEach; ++$group) {
            $groups[] = ['value' => sprintf('00000000-0000-4000-9000-%012d', $group), 'display' => sprintf('Team %d', $group), 'type' => 'direct'];
        }
        $resources = new InMemoryResources();
        $users = ExampleDirectory::users();
        for ($person = 1; $person <= $persons; ++$person) {
            $id = sprintf('00000000-0000-4000-8000-%012d', $person);
            $resources->add(ExampleDirectory::NAME, $users, new Candidate($id, [
                'schemas' => [UserSchema::URN],
                'id' => $id,
                'userName' => 'person' . $person,
                'groups' => $groups,
            ]));
        }

        return $resources;
    }
}
