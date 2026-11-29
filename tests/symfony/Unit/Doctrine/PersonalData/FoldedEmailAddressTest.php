<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Unit\Doctrine\PersonalData;

use App\Doctrine\PersonalData\FoldedEmailAddress;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Decision 0011, RFC 5321 §2.4
 */
final class FoldedEmailAddressTest extends TestCase
{
    #[Test]
    #[DataProvider('provideSpellingsOfOneMailbox')]
    public function twoSpellingsOfOneMailboxAreIndexedAlike(string $one, string $other): void
    {
        // When / Then
        static::assertSame(new FoldedEmailAddress()->project($one), new FoldedEmailAddress()->project($other));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideSpellingsOfOneMailbox(): iterable
    {
        yield 'the local part in another case' => ['alice@acme.example', 'Alice@acme.example'];
        yield 'the domain in another case' => ['alice@acme.example', 'alice@ACME.example'];
        yield 'a quoted local part, RFC 5322 §3.2.4' => ['alice@acme.example', '"alice"@acme.example'];
        yield 'a quoted pair' => ['alice@acme.example', '"al\ice"@acme.example'];
    }

    #[Test]
    public function aQuotedLocalPartNoAtomHoldsIsAnotherMailbox(): void
    {
        // When / Then
        static::assertNotSame(new FoldedEmailAddress()->project('alice@acme.example'), new FoldedEmailAddress()->project('"alice."@acme.example'));
    }
}
