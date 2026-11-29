<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Unit\Http;

use App\Http\SourceScheme;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * CSP Level 3 §2.3.1, RFC 8252 §7.1, §8.4
 */
final class SourceSchemeTest extends TestCase
{
    #[Test]
    #[DataProvider('provideSources')]
    public function aSourceIsTheSchemeOfAPrivateUseUriWhenItIsASchemeWithAPeriodAndNothingElse(string $source, bool $isOne): void
    {
        // When / Then
        static::assertSame($isOne, SourceScheme::isOne($source));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function provideSources(): iterable
    {
        yield 'a private-use scheme' => ['com.example.app:', true];
        yield 'a private-use scheme in capitals' => ['Com.Example.App:', true];
        yield 'a scheme of the web, which would reach every site' => ['https:', false];
        yield 'a scheme without a period' => ['myapp:', false];
        yield 'no colon' => ['com.example.app', false];
        yield 'a path after the scheme' => ['com.example.app:/callback', false];
        yield 'a directive after the scheme' => ['com.example.app:;sandbox', false];
        yield 'a second policy after the scheme' => ['com.example.app:,sandbox', false];
        yield 'a space before a second source' => ['com.example.app: https:', false];
        yield 'a line break after the scheme' => ["com.example.app:\n", false];
        yield 'a period first' => ['.example.app:', false];
    }
}
