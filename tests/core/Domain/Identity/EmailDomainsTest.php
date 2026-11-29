<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Domain\Identity;

use Beffroi\Core\Domain\Identity\EmailDomain;
use Beffroi\Core\Domain\Identity\EmailDomains;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Decisions 0029 and 0063, beffroi/saml S-44
 */
final class EmailDomainsTest extends TestCase
{
    #[Test]
    public function eachDomainIsHeldOnceInTheOrderItWasDeclared(): void
    {
        // When
        $domains = new EmailDomains([new EmailDomain('Acme.Example'), new EmailDomain('acme.test'), new EmailDomain('ACME.EXAMPLE')]);

        // Then
        static::assertEquals([new EmailDomain('acme.example'), new EmailDomain('acme.test')], $domains->all);
    }

    #[Test]
    #[DataProvider('provideDomains')]
    public function theyAnswerForADeclaredDomainWholeAndForNoneUnderIt(string $domain, bool $answered): void
    {
        // When / Then
        static::assertSame($answered, new EmailDomains([new EmailDomain('acme.example')])->answerFor(new EmailDomain($domain)));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function provideDomains(): iterable
    {
        yield 'a declared domain' => ['acme.example', true];
        yield 'a declared domain in another case' => ['ACME.example', true];
        yield 'a domain under it' => ['mail.acme.example', false];
        yield 'a domain that ends with it' => ['notacme.example', false];
    }
}
