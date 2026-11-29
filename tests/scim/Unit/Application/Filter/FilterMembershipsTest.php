<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Application\Filter;

use Beffroi\Scim\Application\Filter\ResourceFilter;
use Beffroi\Scim\Domain\Error\ScimType;
use Beffroi\Scim\Port\ResourceIndexInterface;
use Beffroi\Scim\Tests\Fixture\ExampleDirectory;
use Beffroi\Scim\Tests\Fixture\Memberships;
use Beffroi\Scim\Tests\Fixture\RecordingResources;
use Beffroi\Scim\Tests\Fixture\Refusals;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function array_map;
use function implode;
use function range;

/**
 * spec/scim.md section 7: no bound holds the memberships, which the database counts before a candidate is opened
 */
final class FilterMembershipsTest extends TestCase
{
    /**
     * Section 7: 20 persons of 200 groups each, 99 comparisons on each membership, 396 000 values
     */
    #[Test]
    public function theMembershipsPastTheValuesOfTheBoundAreAnsweredTooManyBeforeACandidateIsOpened(): void
    {
        // Given
        $index = Memberships::of(20, 200);
        $candidates = new RecordingResources(Memberships::of(20, 200));

        // When
        $error = Refusals::of(static fn () => new ResourceFilter($index, $candidates)->filter(
            ExampleDirectory::NAME,
            ExampleDirectory::users(),
            self::onEachMembership(),
        ));

        // Then
        static::assertSame([400, ScimType::TooMany, ResourceFilter::TOO_MANY_VALUES, []], [
            $error->status,
            $error->scimType,
            $error->detail,
            $candidates->asked,
        ]);
    }

    /**
     * Section 7: 20 persons of 100 groups each, 99 comparisons on each membership, 198 000 values
     */
    #[Test]
    public function theMembershipsWithinTheValuesOfTheBoundAreAnswered(): void
    {
        // Given
        $resources = Memberships::of(20, 100);

        // When
        $filtered = new ResourceFilter($resources, $resources)->filter(ExampleDirectory::NAME, ExampleDirectory::users(), self::onEachMembership());

        // Then
        static::assertSame(0, $filtered->total());
    }

    /**
     * Section 7, ResourceCandidatesInterface: a candidate that holds more memberships than the database counted, one
     * written between the count and the opening, is refused
     */
    #[Test]
    public function theMembershipsReadPastThoseCountedAreAnsweredTooMany(): void
    {
        // Given
        $index = static::createStub(ResourceIndexInterface::class);
        $index->method('count')->willReturn(20);
        $index->method('countValues')->willReturn(19);
        $candidates = Memberships::of(20, 1);

        // When
        $error = Refusals::of(static fn () => new ResourceFilter($index, $candidates)->filter(
            ExampleDirectory::NAME,
            ExampleDirectory::users(),
            'groups.display co "zz"',
        ));

        // Then
        static::assertSame([ScimType::TooMany, ResourceFilter::TOO_MANY_VALUES], [$error->scimType, $error->detail]);
    }

    private static function onEachMembership(): string
    {
        return 'groups[' . implode(' or ', array_map(static fn (int $term): string => 'display co "zz' . $term . '"', range(1, 99))) . ']';
    }
}
