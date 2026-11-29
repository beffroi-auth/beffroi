<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Unit\Http;

use App\Http\PolicyCompletion;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

/**
 * CSP Level 3 §2.3.1
 */
final class PolicyCompletionTest extends TestCase
{
    #[Test]
    #[DataProvider('provideSourcesThatAreNeither')]
    public function aSourceThatIsNeitherAnOriginNorTheSchemeOfAPrivateUseUriIsRefused(string $source): void
    {
        // Given
        $completion = new PolicyCompletion('_test_targets', 'form-action');
        $request = Request::create('https://op.test/consent');

        // Then
        $this->expectException(LogicException::class);
        $this->expectExceptionMessageIsOrContains('A page names an origin in its Content-Security-Policy as a scheme, a host and a port');

        // When
        $completion->mayReachSource($request, $source);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideSourcesThatAreNeither(): iterable
    {
        yield 'a scheme of the web, which would reach every site' => ['https:'];
        yield 'a private-use scheme followed by a directive' => ['com.example.app:;sandbox'];
        yield 'a keyword' => ["'unsafe-inline'"];
    }
}
