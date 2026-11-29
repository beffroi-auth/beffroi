<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client;

use function array_all;
use function array_any;
use function array_find;
use function array_flip;
use function array_map;
use function array_unique;
use function array_values;
use Beffroi\Core\Domain\Author\AClient;
use Beffroi\Core\Domain\Encoding\PlainText;
use Beffroi\Core\Domain\Key\SignatureAlgorithmInterface;
use Beffroi\Oidc\Domain\AuthorizationDetails\AuthorizationDetails;
use Beffroi\Oidc\Domain\Ciba\DeliveryModeInterface;
use Beffroi\Oidc\Domain\Ciba\NotifiesTheClientInterface;
use Beffroi\Oidc\Domain\Client\ApplicationType\ApplicationTypeInterface;
use Beffroi\Oidc\Domain\Client\ApplicationType\WebApplication;
use Beffroi\Oidc\Domain\Client\Certificate\CertificateIdentityInterface;
use Beffroi\Oidc\Domain\Client\RequestObject\AnyRegisteredAlgorithm;
use Beffroi\Oidc\Domain\Client\RequestObject\RequestObjectSigningInterface;
use Beffroi\Oidc\Domain\Exchange\MayAct;
use Beffroi\Oidc\Domain\Resource\ResourceIndicator;
use Beffroi\Oidc\Domain\Resource\ResourceIndicators;
use Beffroi\Oidc\Domain\Scope\Scope;
use Beffroi\Oidc\Domain\Scope\Scopes;
use Beffroi\Oidc\Domain\Token\TokenAudience;
use Beffroi\Oidc\Exception\InvalidArgumentException;
use Beffroi\Oidc\Exception\InvalidClientMetadataException;
use Beffroi\Oidc\Exception\InvalidRedirectUriException;
use function implode;
use function in_array;
use function preg_match;
use function sprintf;

/**
 * RFC 7591 §2
 */
final readonly class ClientRegistration
{
    private const string CLIENT_ID_PATTERN = '/^[\x21-\x7E](?:[\x20-\x7E]*[\x21-\x7E])?$/D';

    private const string ASSERTION_SIGNING = 'token_endpoint_auth_signing_alg';

    private const string UNSIGNED = 'none';

    private const string BACKCHANNEL_SIGNING = 'backchannel_authentication_request_signing_alg';

    /**
     * @var list<RedirectUri>
     */
    public array $redirectUris;

    /**
     * @var list<RedirectUri>
     */
    public array $postLogoutRedirectUris;

    /**
     * @var list<GrantTypeName>
     */
    public array $grantTypes;

    /**
     * @var list<RequestUri>
     */
    public array $requestUris;

    /**
     * @var list<ResourceIndicator>
     */
    public array $resources;

    /**
     * @var list<non-empty-string>
     */
    public array $authorizationDetailsTypes;

    /**
     * OIDC Registration §2, in order of preference
     *
     * @var list<non-empty-string>
     */
    public array $defaultAcrValues;

    public Scopes $allowedScopes;

    public ResponseFormat $idToken;

    public ResponseFormat $userInfo;

    public ResponseFormat $authorizationResponse;

    /**
     * RFC 9701 §5, §6: signed, then encrypted as well when the client registered it.
     */
    public ResponseFormat $introspectionResponse;

    /**
     * @param list<RedirectUri> $redirectUris
     * @param list<RedirectUri> $postLogoutRedirectUris
     * @param list<GrantTypeName> $grantTypes at least one
     * @param non-empty-string|null $subjectType
     * @param list<ResourceIndicator> $resources
     * @param list<string> $authorizationDetailsTypes
     * @param list<RequestUri> $requestUris
     * @param non-empty-string|null $assertionSigningAlgorithm
     * @param int<0, max>|null $defaultMaxAge in seconds, OIDC Registration §2
     * @param list<string> $defaultAcrValues
     *
     * @throws InvalidArgumentException
     */
    public function __construct(
        public string $clientId,
        public ClientPresentation $presentation,
        public ClientAuthenticationMethodInterface $authenticationMethod,
        public bool $registersASecret,
        array $redirectUris,
        public AccessTokenShapeInterface $accessTokenShape,
        array $postLogoutRedirectUris = [],
        array $grantTypes = [new GrantTypeName('authorization_code')],
        ?Scopes $allowedScopes = null,
        public bool $requiresConsent = true,
        ?ResponseFormat $idToken = null,
        public bool $requiresPkce = true,
        public ?ClientUri $backChannelLogoutUri = null,
        public bool $backChannelLogoutSessionRequired = false,
        public ?ClientUri $frontChannelLogoutUri = null,
        public bool $frontChannelLogoutSessionRequired = false,
        public ?ClientJwks $jwks = null,
        public ?ClientUri $jwksUri = null,
        public ?CertificateIdentityInterface $certificateIdentity = null,
        public bool $requiresPushedAuthorizationRequests = false,
        public RequestObjectSigningInterface $requestObjectSigning = new AnyRegisteredAlgorithm(),
        array $requestUris = [],
        ?ResponseFormat $authorizationResponse = null,
        ?ResponseFormat $userInfo = null,
        public bool $requiresSenderConstrainedTokens = false,
        public bool $requiresSignedRequestObject = false,
        array $resources = [],
        public ?DeliveryModeInterface $backchannelTokenDeliveryMode = null,
        public ?ClientUri $backchannelClientNotificationEndpoint = null,
        public ?TokenExchange $tokenExchange = null,
        public ?MayAct $mayAct = null,
        array $authorizationDetailsTypes = [],
        public bool $requiresCertificateBoundTokens = false,
        public ?string $subjectType = null,
        public ?ClientUri $sectorIdentifierUri = null,
        public ?InitiateLoginUri $initiateLoginUri = null,
        public ?string $softwareId = null,
        public ?string $softwareVersion = null,
        public bool $requiresDpopBoundTokens = false,
        ?ResponseFormat $introspectionResponse = null,
        public ApplicationTypeInterface $applicationType = new WebApplication(),
        public ?string $assertionSigningAlgorithm = null,
        public ?int $defaultMaxAge = null,
        array $defaultAcrValues = [],
        public ?SignatureAlgorithmInterface $backchannelAuthenticationRequestSigning = null,
    ) {
        $this->allowedScopes = $allowedScopes ?? new Scopes([Scope::openid()]);
        $this->idToken = $idToken ?? ResponseFormat::signed();
        $this->authorizationResponse = $authorizationResponse ?? ResponseFormat::signed();
        $this->userInfo = $userInfo ?? ResponseFormat::unsigned();
        $this->introspectionResponse = $introspectionResponse ?? ResponseFormat::signed();

        $this->redirectUris = self::unique($redirectUris);
        $this->postLogoutRedirectUris = self::unique($postLogoutRedirectUris);
        $this->grantTypes = self::unique($grantTypes);
        $this->requestUris = self::unique($requestUris);
        $this->resources = self::unique($resources);
        $this->authorizationDetailsTypes = self::uniqueNames($authorizationDetailsTypes);
        $this->defaultAcrValues = self::uniqueNames($defaultAcrValues);

        $this->assertHoldsTogether();
    }

    /**
     * RFC 6749 appendix A.1, without a leading or trailing space
     */
    public static function isClientIdentifier(string $value): bool
    {
        return preg_match(self::CLIENT_ID_PATTERN, $value) === 1;
    }

    public function isPublic(): bool
    {
        return ! $this->authenticationMethod->authenticatesClient();
    }

    /**
     * RFC 6749 §3.1.2.3, RFC 8252 §7.3
     *
     * The port of a loopback redirection may vary for every client, confidential as well as public.
     */
    public function hasRedirectUri(string $redirectUri): bool
    {
        return array_any(
            $this->redirectUris,
            static fn (RedirectUri $registered): bool => $registered->matches($redirectUri) || $registered->matchesOnAnyPort($redirectUri),
        );
    }

    /**
     * OIDC Core §6.2, OIDC Registration §2
     *
     * Returns the registered value, so that nothing fetches a URL a request wrote.
     */
    public function registeredRequestUri(string $requestUri): ?RequestUri
    {
        return array_find($this->requestUris, static fn (RequestUri $registered): bool => $registered->value === $requestUri);
    }

    /**
     * RP-Initiated Logout §2, RFC 8252 §7.3
     */
    public function hasPostLogoutRedirectUri(string $redirectUri): bool
    {
        return array_any(
            $this->postLogoutRedirectUris,
            static fn (RedirectUri $registered): bool => $registered->matches($redirectUri) || $registered->matchesOnAnyPort($redirectUri),
        );
    }

    public function allowsGrant(GrantTypeName $grantType): bool
    {
        return array_any($this->grantTypes, static fn (GrantTypeName $registered): bool => $registered->equals($grantType));
    }

    /**
     * RFC 8707 §2.1
     */
    public function allowsResources(ResourceIndicators $resources): bool
    {
        return $this->resources !== [] && new ResourceIndicators($this->resources)->covers($resources);
    }

    /**
     * RFC 9396 §11
     */
    public function allowsAuthorizationDetails(AuthorizationDetails $details): bool
    {
        return array_all(
            $details->types(),
            fn (string $type): bool => in_array($type, $this->authorizationDetailsTypes, true),
        );
    }

    /**
     * RFC 8707 §2
     */
    public function mayBeAddressedTo(TokenAudience $audience): bool
    {
        $addressable = array_flip([
            $this->clientId,
            ...array_map(static fn (ResourceIndicator $registered): string => $registered->value, $this->resources),
        ]);

        return array_all($audience->values, static fn (string $value): bool => isset($addressable[$value]));
    }

    public function registersAnEncryption(): bool
    {
        return (
            $this->idToken->isEncrypted()
            || $this->authorizationResponse->isEncrypted()
            || $this->userInfo->isEncrypted()
            || $this->introspectionResponse->isEncrypted()
        );
    }

    public function publishesKeys(): bool
    {
        return $this->jwks !== null || $this->jwksUri !== null;
    }

    public function publishedKeys(): ClientJwks|ClientUri|null
    {
        return $this->jwks ?? $this->jwksUri;
    }

    /**
     * RFC 8252 §8.6
     *
     * A confidential client proves itself by its authentication, a public one only by where its code goes.
     */
    public function identityIsAssuredAt(RedirectUri $redirectUri): bool
    {
        return ! $this->isPublic() || $redirectUri->provesItsRecipient();
    }

    /**
     * RFC 8252 §8.6
     */
    public function identityIsAssuredAtEveryRedirectUri(): bool
    {
        return array_all($this->redirectUris, $this->identityIsAssuredAt(...));
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertHoldsTogether(): void
    {
        if (! self::isClientIdentifier($this->clientId)) {
            throw new InvalidArgumentException(sprintf(
                'The client identifier "%s" must be made of visible ASCII characters (RFC 6749 appendix A.1).',
                $this->clientId,
            ));
        }
        if (! AClient::holds($this->clientId)) {
            throw new InvalidArgumentException(sprintf(
                'The client identifier "%s" is longer than the %d characters an act names its client by (decision 0066).',
                $this->clientId,
                PlainText::MAX_LENGTH,
            ));
        }
        if ($this->presentation->name === '') {
            throw new InvalidArgumentException(sprintf('The client "%s" has a name.', $this->clientId));
        }
        if (in_array('', $this->presentation->contacts, true)) {
            throw new InvalidArgumentException(sprintf('The client "%s" registers no empty contact (OIDC Registration section 2).', $this->clientId));
        }
        if ($this->authenticationMethod instanceof SecretBearingMethodInterface && ! $this->registersASecret) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" authenticates with %s and therefore needs a secret.',
                $this->clientId,
                $this->authenticationMethod->name(),
            ));
        }
        if (! $this->authenticationMethod instanceof SecretBearingMethodInterface && $this->registersASecret) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" authenticates with %s, which proves no shared secret, and therefore cannot hold a secret.',
                $this->clientId,
                $this->authenticationMethod->name(),
            ));
        }
        if ($this->jwks !== null && $this->jwksUri !== null) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" publishes its keys either inline in "jwks" or behind a "jwks_uri", never both (RFC 7591 section 2).',
                $this->clientId,
            ));
        }
        if ($this->authenticationMethod instanceof KeyBearingMethodInterface && ! $this->publishesKeys()) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" authenticates with %s, which verifies a signature of the client, and therefore publishes its keys in "jwks" or behind a "jwks_uri" (RFC 7591 section 2).',
                $this->clientId,
                $this->authenticationMethod->name(),
            ));
        }
        if ($this->requestObjectSigning->needsPublishedKeys() && ! $this->publishesKeys()) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" registers a request_object_signing_alg, whose signature is verified against a key of the client, and therefore publishes its keys in "jwks" or behind a "jwks_uri" (RFC 7591 section 2).',
                $this->clientId,
            ));
        }
        $backchannelSigning = $this->backchannelAuthenticationRequestSigning;
        if ($backchannelSigning !== null && $this->backchannelTokenDeliveryMode === null) {
            throw new InvalidClientMetadataException(self::BACKCHANNEL_SIGNING, null, sprintf(
                'The client "%s" registers a backchannel_authentication_request_signing_alg and no backchannel token delivery mode, and so makes no backchannel authentication request to sign (CIBA Core section 4).',
                $this->clientId,
            ));
        }
        if ($backchannelSigning !== null && ! $this->publishesKeys()) {
            throw new InvalidClientMetadataException(self::BACKCHANNEL_SIGNING, null, sprintf(
                'The client "%s" registers a backchannel_authentication_request_signing_alg, whose signature is verified against a key of the client, and therefore publishes its keys in "jwks" or behind a "jwks_uri" (CIBA Core section 4).',
                $this->clientId,
            ));
        }
        if ($backchannelSigning !== null && ! $this->requestObjectSigning->readsObjectsSignedWith($backchannelSigning)) {
            throw new InvalidClientMetadataException(self::BACKCHANNEL_SIGNING, null, sprintf(
                'The client "%s" signs its backchannel authentication requests with "%s", which its request_object_signing_alg does not accept: a backchannel authentication request is read as a request object, under both (CIBA Core section 7.1.1, OIDC Registration section 2).',
                $this->clientId,
                $backchannelSigning->name(),
            ));
        }
        if ($this->requiresSignedRequestObject && $this->requestObjectSigning->acceptsUnsigned()) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" has its requests read only from a request object it signed (require_signed_request_object), and therefore registers no request_object_signing_alg under which an unsigned one is read (RFC 9101 section 10.5).',
                $this->clientId,
            ));
        }
        if (! $this->introspectionResponse->isSigned) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" registers an introspection response that is not signed, and the provider signs every introspection response it answers in a JWT (RFC 9701 section 5).',
                $this->clientId,
            ));
        }
        if ($this->registersAnEncryption() && ! $this->publishesKeys()) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" registers an encrypted response, which is addressed to a key of the client, and therefore publishes its keys in "jwks" or behind a "jwks_uri" (RFC 7591 section 2).',
                $this->clientId,
            ));
        }
        if ($this->authenticationMethod instanceof CertificateIdentityBearingMethodInterface && $this->certificateIdentity === null) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" authenticates with %s, which recognises it by what its certificate says about it, and therefore registers one of the values of RFC 8705 section 2.1.2.',
                $this->clientId,
                $this->authenticationMethod->name(),
            ));
        }
        if (! $this->authenticationMethod instanceof CertificateIdentityBearingMethodInterface && $this->certificateIdentity !== null) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" authenticates with %s, which reads nothing of a certificate, and therefore registers none of the values of RFC 8705 section 2.1.2.',
                $this->clientId,
                $this->authenticationMethod->name(),
            ));
        }
        if (
            $this->requiresDpopBoundTokens
            && ($this->requiresCertificateBoundTokens || $this->authenticationMethod instanceof CertificateBindingMethodInterface)
        ) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" registers dpop_bound_access_tokens while its tokens are bound to its certificate, by tls_client_certificate_bound_access_tokens or by the mutual TLS it authenticates with, and a token is bound to one thing (RFC 9449 section 5.2, RFC 8705 section 3).',
                $this->clientId,
            ));
        }
        $this->assertAssertionSigningHolds();
        if ($this->grantTypes === []) {
            throw new InvalidArgumentException(sprintf('The client "%s" is allowed at least one grant type.', $this->clientId));
        }
        if (array_any($this->resources, fn (ResourceIndicator $resource): bool => $resource->value === $this->clientId)) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" names itself among its resources, and a token asked for a resource would be addressed to the client, which reads UserInfo with it (RFC 8707 section 2, OIDC Core section 5.3).',
                $this->clientId,
            ));
        }
        foreach ($this->redirectUris as $redirectUri) {
            $this->applicationType->assertAdmits($this->clientId, $redirectUri);
        }
        foreach (['redirect_uris' => $this->redirectUris, 'post_logout_redirect_uris' => $this->postLogoutRedirectUris] as $member => $redirectUris) {
            foreach ($redirectUris as $redirectUri) {
                if ($this->isPublic() && $redirectUri->isPlainHttpOnAName()) {
                    throw new InvalidRedirectUriException($member, null, sprintf(
                        'The client "%s" is public and sends its browser back to "%s" in plain HTTP: a public client registers the loopback interface by its IP literal, 127.0.0.1 or [::1], and never by a name (RFC 8252 section 8.3).',
                        $this->clientId,
                        $redirectUri->value,
                    ));
                }
            }
        }
        if (! $this->requiresPkce && $this->isPublic()) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" is public and must use PKCE (RFC 9700 section 2.1.1): requires_pkce cannot be false.',
                $this->clientId,
            ));
        }
        foreach ($this->redirectUris as $redirectUri) {
            if (! $this->requiresConsent && ! $this->identityIsAssuredAt($redirectUri)) {
                throw new InvalidArgumentException(sprintf(
                    'The client "%s" is public and sends its code to "%s", where any program of the device may receive it: requires_consent cannot be false (RFC 8252 section 8.6).',
                    $this->clientId,
                    $redirectUri->value,
                ));
            }
        }
        if ($this->backChannelLogoutSessionRequired && $this->backChannelLogoutUri === null) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" requires a "sid" in its logout token but registers no backchannel_logout_uri to receive one (Back-Channel Logout 1.0 §2.2).',
                $this->clientId,
            ));
        }
        if ($this->frontChannelLogoutSessionRequired && $this->frontChannelLogoutUri === null) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" requires an "iss" and a "sid" on its logout URI but registers no frontchannel_logout_uri to carry them (Front-Channel Logout 1.0 §3).',
                $this->clientId,
            ));
        }
        if ($this->backchannelTokenDeliveryMode instanceof NotifiesTheClientInterface && $this->backchannelClientNotificationEndpoint === null) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" registers the "%s" backchannel token delivery mode, where the provider calls it back, but registers no backchannel_client_notification_endpoint to be called at (CIBA Core section 7.1).',
                $this->clientId,
                $this->backchannelTokenDeliveryMode->name(),
            ));
        }
        if (! $this->backchannelTokenDeliveryMode instanceof NotifiesTheClientInterface && $this->backchannelClientNotificationEndpoint !== null) {
            throw new InvalidArgumentException(sprintf(
                'The client "%s" registers a backchannel_client_notification_endpoint but no backchannel token delivery mode where the provider calls it (CIBA Core section 7.1).',
                $this->clientId,
            ));
        }
    }

    /**
     * OIDC Registration §2
     *
     * A method that signs no assertion leaves the algorithm without effect until the client registers one that does.
     *
     * @throws InvalidClientMetadataException
     */
    private function assertAssertionSigningHolds(): void
    {
        $algorithm = $this->assertionSigningAlgorithm;
        if ($algorithm === null) {
            return;
        }
        if ($algorithm === self::UNSIGNED) {
            throw new InvalidClientMetadataException(self::ASSERTION_SIGNING, null, sprintf(
                'The client "%s" registers "%s" as its %s, which OIDC Registration section 2 forbids.',
                $this->clientId,
                self::UNSIGNED,
                self::ASSERTION_SIGNING,
            ));
        }
        $method = $this->authenticationMethod;
        if ($method instanceof AssertionMethodInterface && ! in_array($algorithm, $method->assertionSigningAlgorithms(), true)) {
            throw new InvalidClientMetadataException(self::ASSERTION_SIGNING, null, sprintf(
                'The client "%s" authenticates with %s, which verifies an assertion signed with %s, and registers "%s" as its %s (OIDC Registration section 2).',
                $this->clientId,
                $method->name(),
                implode(', ', $method->assertionSigningAlgorithms()),
                $algorithm,
                self::ASSERTION_SIGNING,
            ));
        }
    }

    /**
     * @param list<string> $names
     *
     * @throws InvalidArgumentException when one of them is empty
     *
     * @return list<non-empty-string>
     */
    private function uniqueNames(array $names): array
    {
        $named = [];
        foreach ($names as $name) {
            if ($name === '') {
                throw new InvalidArgumentException(sprintf('The client "%s" registers no empty name in a closed list.', $this->clientId));
            }
            $named[] = $name;
        }

        return array_values(array_unique($named));
    }

    /**
     * Each once, keyed on the value its equals() compares.
     *
     * @template T of RedirectUri|GrantTypeName|RequestUri|ResourceIndicator
     *
     * @param list<T> $items
     *
     * @return list<T>
     */
    private static function unique(array $items): array
    {
        $unique = [];
        foreach ($items as $item) {
            $unique[$item->value] ??= $item;
        }

        return array_values($unique);
    }
}
