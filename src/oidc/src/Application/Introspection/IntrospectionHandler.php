<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Introspection;

use Beffroi\Core\Domain\Session\RequestContext;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Exception\KeyNotFoundException;
use Beffroi\Core\Exception\KmsUnavailableException;
use Beffroi\Core\Port\JwsSignerInterface;
use Beffroi\Core\Port\SignatureAlgorithmsInterface;
use Beffroi\Oidc\Application\Client\ClientAuthenticator;
use Beffroi\Oidc\Application\Request\RequestParameters;
use Beffroi\Oidc\Application\Token\AccessTokenInspector;
use Beffroi\Oidc\Domain\Client\Certificate\ClientCertificate;
use Beffroi\Oidc\Domain\Client\Client;
use Beffroi\Oidc\Domain\Event\IntrospectionAnswered;
use Beffroi\Oidc\Domain\Introspection\IntrospectionResponse;
use Beffroi\Oidc\Domain\Token\InspectedAccessToken;
use Beffroi\Oidc\Domain\Token\JwtPayload;
use Beffroi\Oidc\Exception\ClientKeysUnavailableException;
use Beffroi\Oidc\Exception\InvalidClientException;
use Beffroi\Oidc\Exception\InvalidTokenException;
use Beffroi\Oidc\Exception\LogicException;
use Beffroi\Oidc\Exception\OAuth2Exception;
use Beffroi\Oidc\Port\EndpointLocatorInterface;
use Psr\EventDispatcher\EventDispatcherInterface;
use function sprintf;

/**
 * RFC 7662 §2, RFC 9701 §4, §5
 */
final readonly class IntrospectionHandler
{
    /**
     * @param JwsSignerInterface $signer deprecated, read only without $responses to sign as 0.1.0 did; 0.2.0 removes it
     * @param SignatureAlgorithmsInterface $algorithms deprecated, read only without $responses; 0.2.0 removes it
     * @param IntrospectionResponseIssuer|null $responses without it, a response is signed with the default algorithm
     *                                                    whatever the client registered, and never encrypted
     */
    public function __construct(
        private ClientAuthenticator $clients,
        private EndpointLocatorInterface $endpoints,
        private AccessTokenInspector $tokens,
        private JwsSignerInterface $signer,
        private SignatureAlgorithmsInterface $algorithms,
        private EventDispatcherInterface $events,
        private ?IntrospectionResponseIssuer $responses = null,
    ) {
    }

    /**
     * @param array<string, mixed> $parameters
     * @param bool $signed whether the caller asked for a JWT (RFC 9701 §4); with an IntrospectionResponseIssuer, a
     *                     caller that registered an encryption is answered one whatever it asked
     *
     * @throws OAuth2Exception invalid_client or invalid_request, never for a token that is not active
     * @throws LogicException when the caller registered how its responses are secured and no IntrospectionResponseIssuer
     *                        was given to secure them so
     * @throws KeyNotFoundException when the response is signed with an algorithm the tenant holds no key for
     * @throws KmsUnavailableException
     * @throws ClientKeysUnavailableException when the response is encrypted to a key the caller does not publish
     */
    public function handle(
        Tenant $tenant,
        ?string $authorizationHeader,
        array $parameters,
        RequestContext $context,
        bool $signed,
        ?ClientCertificate $certificate = null,
    ): IntrospectionResponse {
        $caller = $this->clients->authenticate(
            $tenant,
            $this->endpoints->locate($tenant)->introspection,
            $authorizationHeader,
            $parameters,
            $context,
            $certificate,
        )->client;
        if ($caller->registration->isPublic()) {
            throw new InvalidClientException('The introspection endpoint requires client authentication (RFC 7662 section 2.1); a public client has none.');
        }
        $this->assertSecurable($caller);
        $request = RequestParameters::of($parameters);
        $token = $request->required('token');
        $request->optional('token_type_hint');
        $described = $this->tokenOfTheCaller($tenant, $caller, $token, $context);
        $response = $described === null
            ? IntrospectionResponse::inactive()
            : IntrospectionResponse::active($described->token, $tenant->issuer);
        $sealed = $this->responses !== null && $caller->registration->introspectionResponse->isEncrypted();
        $response = $signed || $sealed ? $this->sign($tenant, $caller, $response, $context) : $response;
        $person = $described?->user;
        if ($person !== null) {
            $this->events->dispatch(new IntrospectionAnswered(
                $context->receivedAt,
                $tenant,
                $caller->registration->clientId,
                $person->subject,
                $context,
            ));
        }

        return $response;
    }

    /**
     * RFC 9701 §6: a response weaker than what the client registered is never answered.
     *
     * @throws LogicException
     */
    private function assertSecurable(Client $caller): void
    {
        $format = $caller->registration->introspectionResponse;
        if ($this->responses !== null || $format->signature === null && ! $format->isEncrypted()) {
            return;
        }

        throw new LogicException(sprintf(
            'The client "%s" registered how its introspection responses are signed or encrypted, and this handler was given no IntrospectionResponseIssuer to secure them so.',
            $caller->registration->clientId,
        ));
    }

    /**
     * RFC 7662 §2.2, §4
     */
    private function tokenOfTheCaller(Tenant $tenant, Client $caller, string $token, RequestContext $context): ?InspectedAccessToken
    {
        try {
            $inspected = $this->tokens->inspect($tenant, $token, $context->receivedAt);
        } catch (InvalidTokenException) {
            return null;
        }

        return $inspected->token->client->equals($caller) ? $inspected : null;
    }

    /**
     * RFC 9701 §5, §6
     *
     * @throws KeyNotFoundException
     * @throws KmsUnavailableException
     * @throws ClientKeysUnavailableException
     */
    private function sign(Tenant $tenant, Client $caller, IntrospectionResponse $response, RequestContext $context): IntrospectionResponse
    {
        $claims = [
            'iss' => (string) $tenant->issuer,
            'aud' => $caller->registration->clientId,
            'iat' => $context->receivedAt->getTimestamp(),
            'token_introspection' => $response->members,
        ];

        if ($this->responses !== null) {
            return $response->signed($this->responses->issue($tenant, $caller, $claims));
        }

        return $response->signed($this->signer->sign($tenant, $this->algorithms->defaultAlgorithm(), JwtPayload::encode($claims), [
            'typ' => IntrospectionResponse::JWT_TYPE,
        ]));
    }
}
