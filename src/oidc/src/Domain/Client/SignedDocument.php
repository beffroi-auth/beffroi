<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client;

/**
 * A document the provider signs for a client, under the member of OIDC Registration §2, JARM §3 or RFC 9701 §6 that
 * names its algorithm.
 */
final readonly class SignedDocument
{
    private function __construct(
        public string $member,
        public string $documents,
        public ResponseFormat $format,
    ) {
    }

    /**
     * The introspection responses count only for a client that authenticates, the one that may introspect (RFC 7662
     * §2.1), and that names their algorithm: unnamed, it is one the tenant holds.
     *
     * @return list<self> the ID tokens, the authorization responses, the UserInfo responses and the introspection
     *                    responses of the client
     */
    public static function of(ClientRegistration $registration): array
    {
        $documents = [
            new self('id_token_signed_response_alg', 'ID tokens', $registration->idToken),
            new self('authorization_signed_response_alg', 'authorization responses', $registration->authorizationResponse),
            new self('userinfo_signed_response_alg', 'UserInfo responses', $registration->userInfo),
        ];
        $introspection = $registration->introspectionResponse;
        if (! $registration->isPublic() && $introspection->signature !== null) {
            $documents[] = new self('introspection_signed_response_alg', 'introspection responses', $introspection);
        }

        return $documents;
    }
}
