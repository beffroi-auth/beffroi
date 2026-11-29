<?php

declare(strict_types=1);

namespace App\Controller;

use App\Doctrine\TenantProvider;
use App\Http\ClientRegistrationAnswer;
use Beffroi\Oidc\Application\Client\Registration\ClientConfigurationReader;
use Beffroi\Oidc\Exception\UnauthorizedBearerRequestException;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Attribute\AsController;
use Symfony\Component\HttpKernel\Exception\MethodNotAllowedHttpException;
use Symfony\Component\Routing\Attribute\Route;

/**
 * RFC 7592 §2.1, RFC 9110 §9.3.2
 */
#[AsController]
final readonly class ClientConfigurationReadController
{
    public const string ROUTE = 'beffroi_protocol_client_configuration_read';

    public const string CLIENT_ID = 'client_id';

    public const string PATH = '/register/{' . self::CLIENT_ID . '}';

    public const string METHOD = Request::METHOD_GET;

    public function __construct(
        private TenantProvider $tenants,
        private ClientConfigurationReader $reader,
    ) {
    }

    #[Route(self::PATH, name: self::ROUTE, methods: [self::METHOD])]
    public function __invoke(Request $request, string $client_id): Response
    {
        // The router serves HEAD on a GET route: a read renews the token, and HEAD would drop the body that carries it.
        if ($request->isMethod(Request::METHOD_HEAD)) {
            throw new MethodNotAllowedHttpException([ClientConfigurationDeleteController::METHOD, self::METHOD, ClientConfigurationUpdateController::METHOD]);
        }
        try {
            $response = $this->reader->read($this->tenants->provide(), $client_id, $request->headers->get('Authorization'));
        } catch (UnauthorizedBearerRequestException $exception) {
            return ClientRegistrationAnswer::challenge($exception);
        }

        return ClientRegistrationAnswer::information($response);
    }
}
