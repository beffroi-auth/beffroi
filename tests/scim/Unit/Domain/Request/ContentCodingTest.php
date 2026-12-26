<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Request;

use Beffroi\Scim\Domain\Request\ContentCoding;
use Beffroi\Scim\Tests\Fixture\Refusals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\DoesNotPerformAssertions;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * spec/scim.md section 6.1 step 4
 */
final class ContentCodingTest extends TestCase
{
    /**
     * Section 6.1 step 4, RFC 9110 §8.4
     */
    #[Test]
    #[DataProvider('provideReadCodings')]
    #[DoesNotPerformAssertions]
    public function aBodySentAsItIsIsRead(?string $contentEncoding): void
    {
        // When / Then
        ContentCoding::assertIdentity($contentEncoding);
    }

    /**
     * @return iterable<string, array{string|null}>
     */
    public static function provideReadCodings(): iterable
    {
        yield 'no coding' => [null];
        yield 'an empty coding' => [''];
        yield 'identity' => ['identity'];
        yield 'identity in capitals, between whitespace' => [' IDENTITY '];
    }

    /**
     * Section 6.1 step 4, RFC 9110 §12.5.3, §15.5.16
     */
    #[Test]
    #[DataProvider('provideUnreadCodings')]
    public function aBodySentUnderAnotherCodingIsRefusedWithTheCodingTheProviderReads(string $contentEncoding): void
    {
        // When
        $refusal = Refusals::refusal(static fn () => ContentCoding::assertIdentity($contentEncoding));

        // Then
        static::assertSame(
            [415, null, ContentCoding::DETAIL, ['Accept-Encoding' => 'identity']],
            [$refusal->error->status, $refusal->error->scimType, $refusal->error->detail, $refusal->headers],
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideUnreadCodings(): iterable
    {
        yield 'gzip' => ['gzip'];
        yield 'deflate' => ['deflate'];
        yield 'brotli' => ['br'];
        yield 'gzip, then identity' => ['gzip, identity'];
        yield 'identity, then gzip' => ['identity, gzip'];
    }
}
