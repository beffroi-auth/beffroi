<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use Beffroi\Scim\Bridge\InMemory\InMemoryResources;
use Beffroi\Scim\Domain\Filter\Candidate;
use Beffroi\Scim\Domain\Schema\UserSchema;
use function sprintf;

/**
 * A directory of as many active persons as a test asks, each with a title.
 */
final class LargeDirectory
{
    public static function of(int $persons): InMemoryResources
    {
        $resources = new InMemoryResources();
        $users = ExampleDirectory::users();
        for ($person = 1; $person <= $persons; ++$person) {
            $id = sprintf('00000000-0000-4000-8000-%012d', $person);
            $resources->add(ExampleDirectory::NAME, $users, new Candidate($id, [
                'schemas' => [UserSchema::URN],
                'id' => $id,
                'userName' => 'person' . $person,
                'title' => 'Engineer',
                'active' => true,
            ]));
        }

        return $resources;
    }
}
