<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Fixture;

use Beffroi\Scim\Bridge\InMemory\InMemoryResources;
use Beffroi\Scim\Domain\Filter\Candidate;
use Beffroi\Scim\Domain\Schema\UserSchema;
use function chr;
use function sprintf;
use function str_repeat;

/**
 * Persons whose postal addresses fill their record with values of 1 024 code points that a filter folds: of Greek
 * Extended, which the normalization decomposes letter by letter, or of « e » and U+0301.
 */
final class FoldedRecords
{
    public const string GREEK_EXTENDED = "\u{1F8F}";

    public const string MARKED_E = "e\u{301}";

    public static function of(int $persons, string $letter): InMemoryResources
    {
        $resources = new InMemoryResources();
        $users = ExampleDirectory::users();
        $per = $letter === self::GREEK_EXTENDED ? 10 : 15;
        $repeated = $letter === self::GREEK_EXTENDED ? 1023 : 511;
        for ($person = 1; $person <= $persons; ++$person) {
            $addresses = [];
            for ($address = 0; $address < $per; ++$address) {
                $addresses[] = [
                    'formatted' => chr(97 + ((2 * $address) % 26)) . str_repeat($letter, $repeated),
                    'streetAddress' => chr(97 + (((2 * $address) + 1) % 26)) . str_repeat($letter, $repeated),
                ];
            }
            $id = sprintf('00000000-0000-4000-8000-%012d', $person);
            $resources->add(ExampleDirectory::NAME, $users, new Candidate($id, [
                'schemas' => [UserSchema::URN],
                'id' => $id,
                'userName' => 'person' . $person,
                'addresses' => $addresses,
            ]));
        }

        return $resources;
    }
}
