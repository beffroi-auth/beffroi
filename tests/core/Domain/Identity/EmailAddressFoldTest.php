<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Domain\Identity;

use Beffroi\Core\Domain\Identity\EmailAddressFold;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Decision 0065, RFC 5321 §2.4, UTS #46
 */
final class EmailAddressFoldTest extends TestCase
{
    /**
     * Decision 0065: the form the blind index of an address holds and a filter of SCIM compares by
     */
    #[Test]
    #[DataProvider('provideAddresses')]
    public function anAddressIsFoldedToTheFormItsIndexHolds(string $address, string $folded): void
    {
        // When / Then
        static::assertSame($folded, new EmailAddressFold($address)->value);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideAddresses(): iterable
    {
        yield 'in lower case' => ['ada@example.org', 'ada@example.org'];
        yield 'its local part in capitals, which RFC 5321 §2.4 leaves to the receiving server' => ['Ada.Lovelace@example.org', 'ada.lovelace@example.org'];
        yield 'its domain in capitals' => ['ada@EXAMPLE.ORG', 'ada@example.org'];
        yield 'spaces around it' => ["  ada@example.org\n", 'ada@example.org'];
        yield 'a local part decomposed, in NFC' => ["Rene\u{301}e@example.org", "ren\u{E9}e@example.org"];
        yield 'a domain outside ASCII, as its A-label' => ['ada@Bücher.example', 'ada@xn--bcher-kva.example'];
        yield 'a domain the IDNA refuses, in lower case' => ['ada@EXAMPLE_ORG', 'ada@example_org'];
        yield 'the last at sign separating the domain, of a local part quoted whole read unquoted, RFC 5322 §3.2.4' => ['"a@b"@Example.org', 'a@b@example.org'];
        yield 'no domain' => ['ADA', 'ada'];
        yield 'an empty domain' => ['Ada@', 'ada@'];
    }
}
