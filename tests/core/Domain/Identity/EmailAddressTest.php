<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Domain\Identity;

use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Exception\InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function sprintf;

final class EmailAddressTest extends TestCase
{
    #[Test]
    #[DataProvider('provideValidAddresses')]
    public function itAcceptsAnAddress(string $value): void
    {
        // When / Then
        static::assertSame($value, (string) new EmailAddress($value));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideValidAddresses(): iterable
    {
        yield 'ascii' => ['alice@acme.example'];
        yield 'unicode local part' => ['zoé@acme.example'];
        yield 'a local part quoted whole, RFC 5322 §3.2.4' => ['"alice"@acme.example'];
        yield 'a local part quoted whole that holds a quoted quote' => ['"al\\"ice"@acme.example'];
    }

    #[Test]
    #[DataProvider('provideInvalidAddresses')]
    public function itRejectsAnInvalidAddress(string $value): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);

        // When
        new EmailAddress($value);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideInvalidAddresses(): iterable
    {
        yield 'empty' => [''];
        yield 'no at sign' => ['alice.acme.example'];
        yield 'no domain' => ['alice@'];
        yield 'space' => ['alice smith@acme.example'];
    }

    /**
     * RFC 5322 §3.2.4, §3.4.1
     */
    #[Test]
    #[DataProvider('provideLocalPartsQuotedInPart')]
    public function aLocalPartQuotedInPartIsRefused(string $value): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs(sprintf('"%s" is not a valid email address: its local part is quoted whole or not at all.', $value));

        // When
        new EmailAddress($value);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideLocalPartsQuotedInPart(): iterable
    {
        yield 'a word quoted first' => ['"alice".x@acme.example'];
        yield 'a word quoted last' => ['alice."x"@acme.example'];
        yield 'two quoted words' => ['"alice"."x"@acme.example'];
    }

    /**
     * RFC 5322 §3.4.1: an address written before a local part quoted in part was refused.
     */
    #[Test]
    #[DataProvider('provideLocalPartsQuotedInPart')]
    public function anAddressReadAsWrittenKeepsALocalPartQuotedInPart(string $value): void
    {
        // When
        $address = EmailAddress::asWritten($value);

        // Then
        static::assertSame([$value, true], [$address->value, $address->isQuotedInPart()]);
    }

    /**
     * RFC 5322 §3.2.4
     */
    #[Test]
    #[DataProvider('provideValidAddresses')]
    public function anAddressQuotedWholeOrNotAtAllIsNotQuotedInPart(string $value): void
    {
        // When / Then
        static::assertFalse(EmailAddress::asWritten($value)->isQuotedInPart());
    }

    /**
     * Decision 0011: a stored address is personal data, which its refusal does not quote.
     */
    #[Test]
    public function aStoredValueThatIsNoAddressIsRefusedWithoutBeingQuoted(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('A stored email address is not a valid email address.');

        // When
        EmailAddress::asWritten('alice smith@acme.example');
    }

    /**
     * RFC 6532 §3.1: a local part quoted in part is folded as written, as a build before its refusal folded it.
     */
    #[Test]
    #[DataProvider('provideFoldsOfLocalPartsQuotedInPart')]
    public function aLocalPartQuotedInPartIsFoldedAsWritten(string $localPart, string $folded): void
    {
        // When / Then
        static::assertSame($folded, EmailAddress::foldedLocalPart($localPart));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideFoldsOfLocalPartsQuotedInPart(): iterable
    {
        yield 'a word quoted first' => ['"Alice".X', '"alice".x'];
        yield 'two quoted words' => ['"Alice"."X"', '"alice"."x"'];
    }

    /**
     * RFC 4343 §3
     */
    #[Test]
    #[DataProvider('provideDomains')]
    public function itNamesItsDomainInLowercase(string $value, string $domain): void
    {
        // When / Then
        static::assertSame($domain, new EmailAddress($value)->domain());
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideDomains(): iterable
    {
        yield 'in lowercase' => ['alice@acme.example', 'acme.example'];
        yield 'in another case' => ['Alice@Acme.EXAMPLE', 'acme.example'];
        yield 'after the last at sign of a quoted local part' => ['"alice@home"@acme.example', 'acme.example'];
    }

    /**
     * RFC 5321 §2.4, RFC 6532 §3.1
     */
    #[Test]
    #[DataProvider('provideMailboxes')]
    public function itTellsTheSameMailbox(string $one, string $other, bool $same): void
    {
        // When / Then
        static::assertSame($same, new EmailAddress($one)->isTheSameMailboxAs(new EmailAddress($other)));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function provideMailboxes(): iterable
    {
        yield 'as it was written' => ['alice@acme.example', 'alice@acme.example', true];
        yield 'the domain in another case' => ['alice@acme.example', 'alice@ACME.example', true];
        yield 'the local part in another case' => ['alice@acme.example', 'Alice@acme.example', true];
        yield 'a local part in Unicode in another case' => ['zoé@acme.example', 'ZOÉ@acme.example', true];
        yield 'a local part of conjoining jamo and of the syllable they compose' => ["\u{1100}\u{1161}@acme.example", "\u{AC00}@acme.example", true];
        yield 'a local part of a compatibility ideograph and of its unified ideograph' => ["\u{F900}@acme.example", "\u{8C48}@acme.example", true];
        yield 'another domain' => ['alice@acme.example', 'alice@acme.test', false];
        yield 'another local part' => ['alice@acme.example', 'bob@acme.example', false];
        yield 'a quoted local part, RFC 5322 §3.2.4' => ['"alice"@acme.example', 'Alice@acme.example', true];
        yield 'a quoted pair' => ['"al\\ice"@acme.example', 'alice@acme.example', true];
        yield 'a quoted local part no atom holds' => ['"alice."@acme.example', 'alice@acme.example', false];
    }

    /**
     * Decision 0029, beffroi/saml S-60
     */
    #[Test]
    #[DataProvider('provideSpellings')]
    public function itReadsAnAddressOfAnySpelling(string $written, string $read): void
    {
        // When / Then
        static::assertSame($read, EmailAddress::ofAnySpelling($written)->value);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideSpellings(): iterable
    {
        yield 'in lowercase' => ['alice@acme.example', 'alice@acme.example'];
        yield 'the domain in capitals' => ['alice@ACME.Example', 'alice@acme.example'];
        yield 'the local part in capitals' => ['Alice@acme.example', 'Alice@acme.example'];
        yield 'the domain in a U-label' => ['alice@bücher.example', 'alice@xn--bcher-kva.example'];
        yield 'the domain in a U-label in capitals' => ['alice@BÜCHER.example', 'alice@xn--bcher-kva.example'];
        yield 'a local part in Unicode' => ['zoé@Bücher.example', 'zoé@xn--bcher-kva.example'];
        yield 'after the last at sign of a quoted local part' => ['"alice@home"@Acme.example', '"alice@home"@acme.example'];
    }

    /**
     * Decision 0029, beffroi/saml S-60
     */
    #[Test]
    #[DataProvider('provideUnreadSpellings')]
    public function itRefusesWhatItCannotRead(string $written): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);

        // When
        EmailAddress::ofAnySpelling($written);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideUnreadSpellings(): iterable
    {
        yield 'no at sign' => ['alice.acme.example'];
        yield 'a domain of one label' => ['alice@localhost'];
        yield 'a local part with a space' => ['alice smith@acme.example'];
        yield 'an empty local part' => ['@acme.example'];
    }
}
