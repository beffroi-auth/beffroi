<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Scim;

use App\Tests\Symfony\Functional\Administration\AdministrationTestCase;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Response;

/**
 * spec/scim.md section 5.1, decision 0038
 */
final class ScimOnTheAdministrationPlaneTest extends AdministrationTestCase
{
    /**
     * Decision 0038, architecture §5.2
     */
    #[Test]
    public function aPathOfScimIsHeldToTheGuardOfTheApiAsAnyOtherPath(): void
    {
        // When
        $response = $this->api('/scim/v2/Users/', null);

        // Then
        static::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
    }
}
