<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use Beffroi\Scim\Application\Filter\ResourceFilter;
use Beffroi\Scim\Bridge\InMemory\InMemoryResources;
use Beffroi\Scim\Domain\Filter\Candidate;
use Beffroi\Scim\Domain\Schema\UserSchema;
use function min;
use function sprintf;
use function str_repeat;

/**
 * Persons the directory wrote, whose postal addresses weigh together the bytes a filter folds less a gap, then a
 * person whose title the directory does not know, the bisection of the external audit of the bytes folded.
 */
final class SizedRecords
{
    public const string PERSON = 'the-person';

    /**
     * @return array{InMemoryResources, list<string>} the resources, and the "id" of each in the order of its creation
     */
    public static function before(int $gap, string $title): array
    {
        $resources = new InMemoryResources();
        $users = ExampleDirectory::users();
        $ids = [];
        $left = ResourceFilter::BYTES_FOLDED - $gap;
        for ($filler = 1; $left > 0; ++$filler) {
            $addresses = [];
            for ($address = 0; $address < 62 && $left > 0; ++$address) {
                $bytes = min(1000, $left);
                $addresses[] = ['formatted' => str_repeat('x', $bytes)];
                $left -= $bytes;
            }
            $id = sprintf('00000000-0000-4000-8000-%012d', $filler);
            $ids[] = $id;
            $resources->add(ExampleDirectory::NAME, $users, new Candidate($id, [
                'schemas' => [UserSchema::URN],
                'id' => $id,
                'userName' => 'filler' . $filler,
                'addresses' => $addresses,
            ]));
        }
        $ids[] = self::PERSON;
        $resources->add(ExampleDirectory::NAME, $users, new Candidate(self::PERSON, [
            'schemas' => [UserSchema::URN],
            'id' => self::PERSON,
            'userName' => 'person',
            'title' => $title,
        ]));

        return [$resources, $ids];
    }
}
