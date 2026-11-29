<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Unit\Doctrine\PersonalData;

use App\Doctrine\PersonalData\FoldedEmailAddress;
use Beffroi\Core\Domain\Identity\EmailAddress;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function strrpos;
use function substr;
use Symfony\Component\KeyManagement\BlindIndex\Projection\EmailDomain;
use function trim;

/**
 * Decision 0011, decision 0065
 */
final class FoldedEmailAddressTest extends TestCase
{
    /**
     * Decision 0011: the projection the blind index of an address derives its tag from is the fold a filter of SCIM
     * compares by, and writes for every address the value the projection of the domain of symfony/key-management
     * wrote, so that no tag already written changes
     */
    #[Test]
    #[DataProvider('provideAddresses')]
    public function anAddressIsProjectedAsTheDomainProjectionOfTheComponentFoldsIt(string $address): void
    {
        // Given
        $value = trim($address);
        $at = strrpos($value, '@');
        $written = $at === false
            ? EmailAddress::foldedLocalPart($value)
            : EmailAddress::foldedLocalPart(substr($value, 0, $at)) . '@' . new EmailDomain()->project(substr($value, $at + 1));

        // When / Then
        static::assertSame($written, new FoldedEmailAddress()->project($address));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideAddresses(): iterable
    {
        yield 'in lower case' => ['ada@example.org'];
        yield 'in capitals' => ['Ada.Lovelace@EXAMPLE.ORG'];
        yield 'spaces around it and around its domain' => [' ada@  Example.org  '];
        yield 'a domain outside ASCII' => ['ada@Bücher.example'];
        yield 'a domain already an A-label' => ['ada@xn--bcher-kva.example'];
        yield 'a domain the IDNA refuses' => ['ada@EXAMPLE_ORG'];
        yield 'a domain of a right-to-left script' => ['ada@مثال.إختبار'];
        yield 'a local part outside ASCII' => ['RENÉE@example.org'];
        yield 'a local part decomposed' => ["rene\u{301}e@example.org"];
        yield 'two at signs' => ['"a@b"@Example.org'];
        yield 'no domain' => ['ADA'];
        yield 'an empty domain' => ['ada@'];
        yield 'a domain of a zero' => ['ada@0'];
    }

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
