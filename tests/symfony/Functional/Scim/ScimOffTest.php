<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Scim;

use function iterator_to_array;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Response;

/**
 * spec/scim.md section 5.1
 */
final class ScimOffTest extends ScimTestCase
{
    private const string BUDGET = 'BEFFROI_TEST_ORIGIN_BUDGET';

    protected function tearDown(): void
    {
        parent::tearDown();
        unset($_SERVER[self::BUDGET], $_ENV[self::BUDGET]);
    }

    /**
     * Section 5.1
     */
    #[Test]
    public function theModuleHasTwentyTwoRoutes(): void
    {
        // When
        $routes = iterator_to_array(self::provideRoutesOfTheModule());

        // Then
        static::assertCount(22, $routes);
    }

    /**
     * Section 5.1
     */
    #[Test]
    #[DataProvider('provideRequestsOfTheModule')]
    public function aPathOfTheModuleAnswersWhileItIsOffAsAPathTheProviderDoesNotKnow(string $method, string $path): void
    {
        // When
        $this->browser->request($method, $path, server: ['CONTENT_TYPE' => self::MEDIA_TYPE], content: '{}');

        // Then
        $response = $this->browser->getResponse();
        static::assertSame([Response::HTTP_NOT_FOUND, false], [$response->getStatusCode(), $response->headers->get('Content-Type') === self::MEDIA_TYPE]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideRequestsOfTheModule(): iterable
    {
        yield from self::provideRoutesOfTheModule();
        yield 'a method no endpoint serves' => ['DELETE', '/scim/v2/Users'];
        yield 'an endpoint followed by a slash' => ['GET', '/scim/v2/Users/'];
        yield 'a method HTTP lists' => ['OPTIONS', '/scim/v2/Users'];
        yield 'a method no endpoint serves, under a letter escaped' => ['DELETE', '/%73cim/v2/Users'];
        yield 'a method no endpoint serves, under a slash escaped' => ['DELETE', '/scim/v2%2FUsers'];
        yield 'an endpoint followed by a slash, under a letter escaped' => ['GET', '/%73cim/v2/Users/'];
    }

    /**
     * Section 5.1
     */
    #[Test]
    public function nothingOfTheModuleIsBuiltWhileItIsOff(): void
    {
        // When
        $built = [
            self::getContainer()->get('test.beffroi.scim.endpoints'),
            self::getContainer()->get('test.beffroi.scim.answers'),
        ];

        // Then
        static::assertSame([null, null], $built);
    }

    /**
     * Section 5.1, section 6.1 step 0, decision 0014
     */
    #[Test]
    public function aPathOfTheModuleSpendsNoBudgetWhileItIsOff(): void
    {
        // Given
        $_SERVER[self::BUDGET] = '1';
        $this->browser = self::browser(null, self::kernelOptions());
        $this->browser->disableReboot();
        $this->browser->request('GET', '/scim/v2/Users');

        // When
        $this->browser->request('GET', '/jwks');

        // Then
        static::assertSame(Response::HTTP_OK, $this->browser->getResponse()->getStatusCode());
    }
}
