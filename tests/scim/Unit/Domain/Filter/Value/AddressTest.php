<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\Value\Address;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * spec/scim.md section 6.7, decision 0065
 */
final class AddressTest extends TestCase
{
    /**
     * Decision 0065: the local part in NFC and in lower case, the domain as its A-label
     */
    #[Test]
    #[DataProvider('provideTheSameAddress')]
    public function twoSpellingsOfOneAddressAreEqual(string $one, string $other): void
    {
        // When / Then
        static::assertTrue(Address::of($one)->equals(Address::of($other)));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideTheSameAddress(): iterable
    {
        yield 'in another case' => ['Barbara.Jensen@Example.COM', 'barbara.jensen@example.com'];
        yield 'a domain outside ASCII and its A-label' => ['bjensen@bücher.example', 'bjensen@xn--bcher-kva.example'];
        yield 'spaces around it' => [' bjensen@example.com ', 'bjensen@example.com'];
        yield 'a local part composed and decomposed' => ["ren\u{E9}e@example.com", "rene\u{301}e@example.com"];
        yield 'a value without a domain, in lower case' => ['Babs', 'BABS'];
        yield 'a domain the IDNA refuses, in lower case' => ['bjensen@EXAMPLE_ORG', 'bjensen@example_org'];
    }

    /**
     * Decision 0065
     */
    #[Test]
    #[DataProvider('provideAddressesThatDiffer')]
    public function twoAddressesThatDifferAreNotEqual(string $one, string $other): void
    {
        // When / Then
        static::assertFalse(Address::of($one)->equals(Address::of($other)));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideAddressesThatDiffer(): iterable
    {
        yield 'another local part' => ['bjensen@example.com', 'jsmith@example.com'];
        yield 'another domain' => ['bjensen@example.com', 'bjensen@example.org'];
        yield 'a sharp s, which the lower case keeps' => ['straße@example.com', 'strasse@example.com'];
    }

    /**
     * Section 6.7: the other operators compare the caseless form
     */
    #[Test]
    public function anAddressContainsAStringByItsCaselessForm(): void
    {
        // When / Then
        static::assertTrue(Address::of('Barbara.Jensen@Example.COM')->contains(Address::of('@EXAMPLE.com')));
    }
}
