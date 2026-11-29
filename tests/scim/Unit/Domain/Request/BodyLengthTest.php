<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Request;

use Beffroi\Scim\Domain\Request\BodyLength;
use Beffroi\Scim\Tests\Fixture\Bodies;
use Beffroi\Scim\Tests\Fixture\Refusals;
use function ftell;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function str_repeat;
use function strlen;

/**
 * spec/scim.md section 7, P-5
 */
final class BodyLengthTest extends TestCase
{
    /**
     * Section 7
     */
    #[Test]
    public function aBodyOfTheBoundIsReadWhole(): void
    {
        // When
        $bytes = BodyLength::read(Bodies::of(str_repeat(' ', 524_288)));

        // Then
        static::assertSame(524_288, strlen($bytes));
    }

    /**
     * P-5, section 7, RFC 9110 §15.5.14
     */
    #[Test]
    public function aBodyPastTheBoundIsRefusedAsTooLarge(): void
    {
        // When
        $error = Refusals::of(static fn () => BodyLength::read(Bodies::of(str_repeat(' ', 524_289))));

        // Then
        static::assertSame([413, null, BodyLength::DETAIL], [$error->status, $error->scimType, $error->detail]);
    }

    /**
     * P-5, section 7
     */
    #[Test]
    public function aBodyPastTheBoundIsReadOneBytePastItAndNoFurther(): void
    {
        // Given
        $body = Bodies::of(str_repeat('{', 2 * 1_048_576));

        // When
        Refusals::of(static fn () => BodyLength::read($body));

        // Then
        static::assertSame(524_289, ftell($body));
    }
}
