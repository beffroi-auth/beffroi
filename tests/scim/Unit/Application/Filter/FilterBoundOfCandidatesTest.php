<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Application\Filter;

use Beffroi\Scim\Application\Filter\ResourceFilter;
use Beffroi\Scim\Domain\Error\ScimType;
use Beffroi\Scim\Port\ResourceIndexInterface;
use Beffroi\Scim\Tests\Fixture\ExampleDirectory;
use Beffroi\Scim\Tests\Fixture\LargeDirectory;
use Beffroi\Scim\Tests\Fixture\RecordingResources;
use Beffroi\Scim\Tests\Fixture\Refusals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * spec/scim.md P-11, P-12, section 7
 */
final class FilterBoundOfCandidatesTest extends TestCase
{
    /**
     * Section 7: 1 000 candidates
     */
    #[Test]
    public function aFilterEvaluatedInMemoryOnTheBoundOfItsCandidatesIsAnswered(): void
    {
        // Given
        $resources = LargeDirectory::of(1000);

        // When
        $filtered = new ResourceFilter($resources, $resources)->filter(ExampleDirectory::NAME, ExampleDirectory::users(), 'title co "engineer"');

        // Then
        static::assertSame(1000, $filtered->total());
    }

    /**
     * RFC 7644 §3.4.2.1, §3.12, P-12, section 7: counted before one is opened
     */
    #[Test]
    public function aFilterEvaluatedInMemoryPastTheBoundOfItsCandidatesIsAnsweredTooMany(): void
    {
        // Given
        $index = LargeDirectory::of(1001);
        $candidates = new RecordingResources(LargeDirectory::of(1001));

        // When
        $error = Refusals::of(static fn () => new ResourceFilter($index, $candidates)->filter(
            ExampleDirectory::NAME,
            ExampleDirectory::users(),
            'externalId eq null',
        ));

        // Then
        static::assertSame([400, ScimType::TooMany, ResourceFilter::TOO_MANY_CANDIDATES, []], [
            $error->status,
            $error->scimType,
            $error->detail,
            $candidates->asked,
        ]);
    }

    /**
     * P-11, section 7: a filter that makes acts of the persons it matches opens no more of them than it can write acts
     * of, counted before one is opened
     */
    #[Test]
    public function aFilterEvaluatedInMemoryPastTheBoundOfItsActsIsAnsweredTooMany(): void
    {
        // Given
        $index = LargeDirectory::of(1001);
        $candidates = new RecordingResources(LargeDirectory::of(1001));

        // When
        $error = Refusals::of(static fn () => new ResourceFilter($index, $candidates)->filter(
            ExampleDirectory::NAME,
            ExampleDirectory::users(),
            'title co "engineer"',
        ));

        // Then
        static::assertSame([ScimType::TooMany, ResourceFilter::TOO_MANY_ACTS, []], [$error->scimType, $error->detail, $candidates->asked]);
    }

    /**
     * P-11, P-12, section 7: opened one at a time, and never more than either bound, were more to come than were
     * counted
     */
    #[Test]
    #[DataProvider('provideFiltersOpenedPastTheirBound')]
    public function theCandidatesOpenedPastTheBoundAreAnsweredTooMany(string $filter, string $detail): void
    {
        // Given
        $index = static::createStub(ResourceIndexInterface::class);
        $index->method('count')->willReturn(1);
        $candidates = LargeDirectory::of(1001);

        // When
        $error = Refusals::of(static fn () => new ResourceFilter($index, $candidates)->filter(ExampleDirectory::NAME, ExampleDirectory::users(), $filter));

        // Then
        static::assertSame([ScimType::TooMany, $detail], [$error->scimType, $error->detail]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideFiltersOpenedPastTheirBound(): iterable
    {
        yield 'a filter whose matches are acts' => ['title co "engineer"', ResourceFilter::TOO_MANY_ACTS];
        yield 'a filter on identifiers' => ['externalId eq null', ResourceFilter::TOO_MANY_CANDIDATES];
    }

    /**
     * Section 7: 200 000 values compared, its candidates times the values each of its comparisons reads
     */
    #[Test]
    public function aFilterThatComparesTheValuesOfTheBoundIsAnswered(): void
    {
        // Given
        $resources = LargeDirectory::of(1000);

        // When
        $filtered = new ResourceFilter($resources, $resources)->filter(
            ExampleDirectory::NAME,
            ExampleDirectory::users(),
            'emails[type eq "work" and value co "@example.com"]',
        );

        // Then
        static::assertSame(0, $filtered->total());
    }

    /**
     * Section 7: counted before a candidate is opened, so that the refusal says nothing of the values
     */
    #[Test]
    public function aFilterThatComparesMoreValuesThanTheBoundIsAnsweredTooManyBeforeACandidateIsOpened(): void
    {
        // Given
        $index = LargeDirectory::of(1000);
        $candidates = new RecordingResources(LargeDirectory::of(1000));

        // When
        $error = Refusals::of(static fn () => new ResourceFilter($index, $candidates)->filter(
            ExampleDirectory::NAME,
            ExampleDirectory::users(),
            'emails[type eq "work" and value co "@example.com" and display pr]',
        ));

        // Then
        static::assertSame([ScimType::TooMany, ResourceFilter::TOO_MANY_VALUES, []], [$error->scimType, $error->detail, $candidates->asked]);
    }

    /**
     * Section 7: never more values compared than the bound, were more candidates to come than were counted
     */
    #[Test]
    public function theValuesComparedPastTheBoundAreAnsweredTooMany(): void
    {
        // Given
        $index = static::createStub(ResourceIndexInterface::class);
        $index->method('count')->willReturn(1);
        $candidates = LargeDirectory::of(1000);

        // When
        $error = Refusals::of(static fn () => new ResourceFilter($index, $candidates)->filter(
            ExampleDirectory::NAME,
            ExampleDirectory::users(),
            'emails[type eq "work" and value co "@example.com" and display pr]',
        ));

        // Then
        static::assertSame([ScimType::TooMany, ResourceFilter::TOO_MANY_VALUES], [$error->scimType, $error->detail]);
    }

    /**
     * P-11, section 7: the persons a filter makes acts of are bounded as its candidates are, when the database
     * answers it whole
     */
    #[Test]
    public function aFilterTheDatabaseAnswersPastTheBoundOfItsActsIsAnsweredTooMany(): void
    {
        // Given
        $resources = LargeDirectory::of(1001);

        // When
        $error = Refusals::of(static fn () => new ResourceFilter($resources, $resources)->filter(
            ExampleDirectory::NAME,
            ExampleDirectory::users(),
            'active eq true',
        ));

        // Then
        static::assertSame([400, ScimType::TooMany, ResourceFilter::TOO_MANY_ACTS], [$error->status, $error->scimType, $error->detail]);
    }

    /**
     * P-11, section 7: a filter on identifiers alone makes no act, and the database pages it whatever its size
     */
    #[Test]
    public function aFilterOnIdentifiersTheDatabaseAnswersIsNotBounded(): void
    {
        // Given
        $resources = LargeDirectory::of(1001);

        // When
        $filtered = new ResourceFilter($resources, $resources)->filter(ExampleDirectory::NAME, ExampleDirectory::users(), 'userName pr');

        // Then
        static::assertSame([1001, ['00000000-0000-4000-8000-000000001001']], [$filtered->total(), $filtered->page(1000, 100)]);
    }
}
