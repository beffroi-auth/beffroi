<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Application\Filter;

use Beffroi\Scim\Application\Filter\ResourceFilter;
use Beffroi\Scim\Bridge\InMemory\InMemoryResources;
use Beffroi\Scim\Domain\Error\ScimType;
use Beffroi\Scim\Domain\Filter\Candidate;
use Beffroi\Scim\Tests\Fixture\CountedColours;
use Beffroi\Scim\Tests\Fixture\ExampleDirectory;
use Beffroi\Scim\Tests\Fixture\FoldedRecords;
use Beffroi\Scim\Tests\Fixture\Refusals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function str_repeat;

/**
 * spec/scim.md section 7: the bytes a filter folds, so that its worst cost no longer depends on the script of the text
 */
final class FilterBytesFoldedTest extends TestCase
{
    private const string ON_THE_ADDRESSES = 'addresses[formatted co "zz" or streetAddress co "zz"]';

    /**
     * Section 7: 4 MiB folded, the records of Greek Extended and of « e » and U+0301 the external audit measured
     */
    #[Test]
    #[DataProvider('provideRecordsPastTheBound')]
    public function aFilterThatWouldFoldMoreThanTheBoundIsAnsweredTooMany(string $letter): void
    {
        // Given
        $resources = FoldedRecords::of(100, $letter);

        // When
        $error = Refusals::of(static fn () => new ResourceFilter($resources, $resources)->filter(
            ExampleDirectory::NAME,
            ExampleDirectory::users(),
            self::ON_THE_ADDRESSES,
        ));

        // Then
        static::assertSame([400, ScimType::TooMany, ResourceFilter::TOO_MANY_BYTES], [$error->status, $error->scimType, $error->detail]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideRecordsPastTheBound(): iterable
    {
        yield 'Greek Extended, 100 records of 64 KiB' => [FoldedRecords::GREEK_EXTENDED];
        yield '« e » and U+0301, 100 records of 47 KiB' => [FoldedRecords::MARKED_E];
    }

    /**
     * Section 7: 60 records of Greek Extended, 3.9 MB folded
     */
    #[Test]
    public function aFilterThatFoldsWithinTheBoundIsAnswered(): void
    {
        // Given
        $resources = FoldedRecords::of(60, FoldedRecords::GREEK_EXTENDED);

        // When
        $filtered = new ResourceFilter($resources, $resources)->filter(ExampleDirectory::NAME, ExampleDirectory::users(), self::ON_THE_ADDRESSES);

        // Then
        static::assertSame(0, $filtered->total());
    }

    /**
     * Section 7, P-11: the bytes of a candidate are counted before one of its values is folded, so that the refusal
     * depends on the size of what is opened and never on what it holds
     */
    #[Test]
    public function theBytesOfACandidateAreCountedBeforeItIsFolded(): void
    {
        // Given
        $palette = new CountedColours();
        $resources = new InMemoryResources();
        $resources->add(ExampleDirectory::NAME, $palette, new Candidate('first', ['colours' => [str_repeat('a', 3 * 1024 * 1024)]]));
        $resources->add(ExampleDirectory::NAME, $palette, new Candidate('second', ['colours' => [str_repeat('b', 2 * 1024 * 1024)]]));

        // When
        $error = Refusals::of(static fn () => new ResourceFilter($resources, $resources)->filter(ExampleDirectory::NAME, $palette, 'colours eq "x"'));

        // Then
        static::assertSame([ScimType::TooMany, ResourceFilter::TOO_MANY_BYTES, 1], [$error->scimType, $error->detail, $palette->valuesRead]);
    }
}
