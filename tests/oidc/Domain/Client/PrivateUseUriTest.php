<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Domain\Client;

use Beffroi\Oidc\Domain\Client\PrivateUseUri;
use Beffroi\Oidc\Exception\InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function sprintf;

/**
 * RFC 8252 §7.1
 */
final class PrivateUseUriTest extends TestCase
{
    private const string EXAMPLE = 'com.example.app:/oauth2redirect/example-provider';

    /**
     * RFC 8252 §7.1, RFC 3986 §3.3, §3.4
     */
    #[Test]
    #[DataProvider('provideAcceptedUris')]
    public function itKeepsAUriOfAPrivateUseSchemeAsRegistered(string $value): void
    {
        // When / Then
        static::assertSame($value, new PrivateUseUri($value)->value);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideAcceptedUris(): iterable
    {
        yield 'the example of RFC 8252 section 7.1' => [self::EXAMPLE];
        yield 'a query' => ['com.example.app:/oauth2redirect?app=1'];
        yield 'the root alone' => ['com.example.app:/'];
        yield 'a scheme in capitals (RFC 3986 section 3.1)' => ['Com.Example.App:/oauth2redirect'];
        yield 'a percent-encoded character' => ['com.example.app:/oauth2%20redirect'];
        yield 'the other characters a path admits' => ["com.example.app:/a-b.c_d~e!f\$g&h'i(j)k*l+m,n;o=p:q@r"];
    }

    /**
     * RFC 3986 §3.1
     */
    #[Test]
    public function itReadsItsSchemeLowercased(): void
    {
        // When / Then
        static::assertSame('com.example.app', new PrivateUseUri('Com.Example.App:/oauth2redirect')->scheme);
    }

    /**
     * RFC 8252 §7.1, §8.4, RFC 7595 §3.8, RFC 3986 §3.2, RFC 6749 §3.1.2
     */
    #[Test]
    #[DataProvider('provideRefusedUris')]
    public function itRefusesWhatAPrivateUseUriCannotBe(string $value, string $reason): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs($reason);

        // When
        new PrivateUseUri($value);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideRefusedUris(): iterable
    {
        yield 'a scheme without a period (RFC 8252 section 8.4)' => [
            'myapp:/callback',
            'The URI "myapp:/callback" registered for a client is neither HTTPS nor of a private-use scheme, whose name holds a period, being the reverse of a domain name its application controls, such as com.example.app (RFC 8252 section 8.4, RFC 7595 section 3.8).',
        ];
        yield 'an authority (RFC 8252 section 7.1)' => [
            'com.example.app://callback',
            'The URI "com.example.app://callback" registered for a client is of a private-use scheme, which names no authority: a single slash follows the scheme (RFC 8252 section 7.1, RFC 3986 section 3.2).',
        ];
        yield 'no slash after the scheme' => [
            'com.example.app:callback',
            'The URI "com.example.app:callback" registered for a client is of a private-use scheme, which names no authority: a single slash follows the scheme (RFC 8252 section 7.1, RFC 3986 section 3.2).',
        ];
        yield 'nothing after the scheme' => [
            'com.example.app:',
            'The URI "com.example.app:" registered for a client is of a private-use scheme, which names no authority: a single slash follows the scheme (RFC 8252 section 7.1, RFC 3986 section 3.2).',
        ];
        yield 'a fragment (RFC 6749 section 3.1.2)' => [
            'com.example.app:/callback#x',
            'The URI "com.example.app:/callback#x" registered for a client must not carry a fragment (RFC 6749 section 3.1.2).',
        ];
        yield 'a space' => [
            'com.example.app:/call back',
            'The URI "com.example.app:/call back" registered for a client holds a character that a path and a query do not admit (RFC 3986 sections 3.3 and 3.4).',
        ];
        yield 'a line break, which would end a header' => [
            "com.example.app:/callback\r\nSet-Cookie: x",
            "The URI \"com.example.app:/callback\r\nSet-Cookie: x\" registered for a client holds a character that a path and a query do not admit (RFC 3986 sections 3.3 and 3.4).",
        ];
        yield 'a percent sign that encodes nothing' => [
            'com.example.app:/100%',
            'The URI "com.example.app:/100%" registered for a client holds a character that a path and a query do not admit (RFC 3986 sections 3.3 and 3.4).',
        ];
        yield 'a quote' => [
            'com.example.app:/"callback"',
            'The URI "com.example.app:/"callback"" registered for a client holds a character that a path and a query do not admit (RFC 3986 sections 3.3 and 3.4).',
        ];
    }

    /**
     * RFC 8252 §7.1
     */
    #[Test]
    #[DataProvider('provideUrisOfNoPrivateUseScheme')]
    public function aUriOfTheWebOrOfNoSchemeIsNoneOfIt(string $value): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs(sprintf('The URI "%s" is not written in a private-use scheme (RFC 8252 section 7.1).', $value));

        // When
        new PrivateUseUri($value);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideUrisOfNoPrivateUseScheme(): iterable
    {
        yield 'HTTPS' => ['https://rp.example/callback'];
        yield 'plain HTTP in capitals' => ['HTTP://127.0.0.1/callback'];
        yield 'no scheme' => ['/callback'];
        yield 'a scheme that starts with a digit' => ['1com.example.app:/callback'];
    }

    /**
     * RFC 8252 §7.1
     */
    #[Test]
    #[DataProvider('provideValues')]
    public function aValueIsOutsideTheWebWhenItNamesAnotherSchemeThanHttpAndHttps(string $value, bool $outside): void
    {
        // When / Then
        static::assertSame($outside, PrivateUseUri::isOutsideTheWeb($value));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function provideValues(): iterable
    {
        yield 'a private-use scheme' => [self::EXAMPLE, true];
        yield 'a scheme without a period' => ['myapp:/callback', true];
        yield 'another scheme with an authority' => ['ftp://rp.example/callback', true];
        yield 'HTTPS' => ['https://rp.example/callback', false];
        yield 'HTTPS in capitals' => ['HTTPS://rp.example/callback', false];
        yield 'plain HTTP' => ['http://127.0.0.1/callback', false];
        yield 'no scheme' => ['/callback', false];
        yield 'nothing' => ['', false];
    }

    /**
     * CSP Level 3 §2.3.1
     */
    #[Test]
    public function aFormEndsThereByItsScheme(): void
    {
        // When / Then
        static::assertSame('com.example.app:', new PrivateUseUri('Com.Example.App:/oauth2redirect')->formActionSource());
    }

    /**
     * OAuth 2.0 Form Post Response Mode §2
     */
    #[Test]
    public function itReceivesNoFormPost(): void
    {
        // When / Then
        static::assertFalse(new PrivateUseUri(self::EXAMPLE)->receivesAFormPost());
    }
}
