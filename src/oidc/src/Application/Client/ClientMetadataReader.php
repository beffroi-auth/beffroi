<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Client;

use Beffroi\Core\Domain\Encoding\PlainText;
use function array_any;
use function array_diff;
use function array_filter;
use function array_find;
use function array_key_first;
use function array_keys;
use function array_map;
use function array_search;
use function array_values;
use function count;
use function explode;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Key\SignatureAlgorithmInterface;
use Beffroi\Core\Exception\InvalidArgumentException as CoreInvalidArgumentException;
use Beffroi\Core\Exception\UnsupportedAlgorithmException;
use Beffroi\Core\Port\ContentEncryptionAlgorithmsInterface;
use Beffroi\Core\Port\KeyEncryptionAlgorithmsInterface;
use Beffroi\Core\Port\SignatureAlgorithmsInterface;
use Beffroi\Oidc\Application\Authorization\RequestedInteraction;
use Beffroi\Oidc\Application\Ciba\DeliveryModeNames;
use Beffroi\Oidc\Application\Key\AlgorithmNames;
use Beffroi\Oidc\Application\Token\GrantNames;
use Beffroi\Oidc\Application\Token\ShapeNames;
use Beffroi\Oidc\Domain\Authorization\ResponseTypeNames;
use Beffroi\Oidc\Domain\Ciba\DeliveryModeInterface;
use Beffroi\Oidc\Domain\Client\AccessTokenShapeInterface;
use Beffroi\Oidc\Domain\Client\ApplicationType\ApplicationTypeInterface;
use Beffroi\Oidc\Domain\Client\ApplicationType\ApplicationTypes;
use Beffroi\Oidc\Domain\Client\AssertionMethodInterface;
use Beffroi\Oidc\Domain\Client\Certificate\CertificateIdentities;
use Beffroi\Oidc\Domain\Client\Certificate\CertificateIdentityInterface;
use Beffroi\Oidc\Domain\Client\CertificateBindingMethodInterface;
use Beffroi\Oidc\Domain\Client\ClientAuthenticationMethodInterface;
use Beffroi\Oidc\Domain\Client\ClientJwks;
use Beffroi\Oidc\Domain\Client\ClientPresentation;
use Beffroi\Oidc\Domain\Client\ClientRegistration;
use Beffroi\Oidc\Domain\Client\ClientUri;
use Beffroi\Oidc\Domain\Client\GrantTypeName;
use Beffroi\Oidc\Domain\Client\InitiateLoginUri;
use Beffroi\Oidc\Domain\Client\LanguageTag;
use Beffroi\Oidc\Domain\Client\LanguageTagged;
use Beffroi\Oidc\Domain\Client\Metadata\ClientMetadata;
use Beffroi\Oidc\Domain\Client\Metadata\GrantedMembers;
use Beffroi\Oidc\Domain\Client\Metadata\MembersOfTheDeployment;
use Beffroi\Oidc\Domain\Client\Metadata\NestedMembers;
use Beffroi\Oidc\Domain\Client\RedirectUri;
use Beffroi\Oidc\Domain\Client\RequestUri;
use Beffroi\Oidc\Domain\Client\RequestObject\AnyRegisteredAlgorithm;
use Beffroi\Oidc\Domain\Client\RequestObject\OneRegisteredAlgorithm;
use Beffroi\Oidc\Domain\Client\RequestObject\RequestObjectSigningInterface;
use Beffroi\Oidc\Domain\Client\RequestObject\UnsignedRequestObjects;
use Beffroi\Oidc\Domain\Client\ResponseEncryption;
use Beffroi\Oidc\Domain\Client\ResponseFormat;
use Beffroi\Oidc\Domain\Client\TokenExchange;
use Beffroi\Oidc\Domain\Exchange\MayAct;
use Beffroi\Oidc\Domain\Exchange\TokenTypeIdentifier;
use Beffroi\Oidc\Domain\Resource\ResourceIndicator;
use Beffroi\Oidc\Domain\Scope\Scope;
use Beffroi\Oidc\Domain\Scope\Scopes;
use Beffroi\Oidc\Domain\Token\ClientSubject;
use Beffroi\Oidc\Exception\InvalidArgumentException;
use Beffroi\Oidc\Exception\InvalidClientMetadataException;
use Beffroi\Oidc\Exception\InvalidRedirectUriException;
use Beffroi\Oidc\Exception\UnreadableCertificateException;
use Beffroi\Oidc\Exception\UnreadableClientMetadataException;
use Beffroi\Oidc\Exception\ClientKeysUnavailableException;
use Beffroi\Oidc\Port\JweEncrypterInterface;
use Beffroi\Oidc\Port\CertificateReaderInterface;
use Beffroi\Oidc\Port\ClientAuthenticationMethodsInterface;
use Beffroi\Oidc\Port\PresentedTokenTypesInterface;
use Beffroi\Oidc\Port\ServedAccessTokenShapesInterface;
use Beffroi\Oidc\Port\ServedAuthorizationDetailTypesInterface;
use Beffroi\Oidc\Port\ServedDeliveryModesInterface;
use Beffroi\Oidc\Port\ServedGrantsInterface;
use Beffroi\Oidc\Port\AssignedSubjectTypesInterface;
use Closure;
use function implode;
use function in_array;
use function is_array;
use function is_bool;
use function is_int;
use function is_string;
use function sprintf;
use function strtolower;

/**
 * RFC 7591 §2, OIDC Registration §2
 *
 * Strict on purpose: nothing is cast, and a member nobody reads is refused, so that a declaration with a typo stops the
 * start; a registration leaves out first what unknownIn() names.
 */
final readonly class ClientMetadataReader
{
    /**
     * In characters: a name the provider writes into a sentence of a page and of a text message is read at a glance.
     */
    public const int MAX_NAME_LENGTH = 100;

    public const int MOST_VALUES = 100;

    private const array PAGES = ['client_uri', 'logo_uri', 'policy_uri', 'tos_uri'];

    /**
     * OIDC Registration §2, JARM §3, RFC 9701 §6
     */
    private const string DEFAULT_CONTENT_ENCRYPTION = 'A128CBC-HS256';

    /**
     * RFC 7591 §2.2: the members a client may register again under a language tag, as "client_name#fr".
     */
    private const array HUMAN_READABLE = ['client_name', ...self::PAGES];

    private const array MEMBERS = [
        'client_name',
        'client_uri',
        'logo_uri',
        'policy_uri',
        'tos_uri',
        'contacts',
        'redirect_uris',
        'post_logout_redirect_uris',
        'grant_types',
        'response_types',
        'scope',
        'token_endpoint_auth_method',
        'requires_consent',
        'id_token_signed_response_alg',
        'id_token_encrypted_response_alg',
        'id_token_encrypted_response_enc',
        'userinfo_signed_response_alg',
        'userinfo_encrypted_response_alg',
        'userinfo_encrypted_response_enc',
        'authorization_signed_response_alg',
        'authorization_encrypted_response_alg',
        'authorization_encrypted_response_enc',
        'introspection_signed_response_alg',
        'introspection_encrypted_response_alg',
        'introspection_encrypted_response_enc',
        'requires_pkce',
        'require_pushed_authorization_requests',
        'require_sender_constrained_tokens',
        'require_signed_request_object',
        'tls_client_certificate_bound_access_tokens',
        'dpop_bound_access_tokens',
        'access_token_format',
        'backchannel_logout_uri',
        'backchannel_logout_session_required',
        'frontchannel_logout_uri',
        'frontchannel_logout_session_required',
        'jwks',
        'jwks_uri',
        'request_object_signing_alg',
        'request_object_encryption_alg',
        'request_object_encryption_enc',
        'request_uris',
        'resources',
        'authorization_details_types',
        'backchannel_token_delivery_mode',
        'backchannel_client_notification_endpoint',
        'backchannel_authentication_request_signing_alg',
        // Kept as registered and acted on by nothing while the provider announces no user_code (CIBA Core section 4).
        'backchannel_user_code_parameter',
        'token_exchange',
        'may_act',
        'subject_type',
        'sector_identifier_uri',
        'initiate_login_uri',
        'software_id',
        'software_version',
        'application_type',
        'token_endpoint_auth_signing_alg',
        'default_max_age',
        'default_acr_values',
        // Read and kept: every ID token carries "auth_time", so a client that requires it is served as any other.
        'require_auth_time',
        // Never read as metadata: kept as the mode of registration read it, so that a registration answers unmodified
        // the statement it was read with (RFC 7591 section 3.2.1).
        'software_statement',
        ...CertificateIdentities::NAMES,
    ];

    public function __construct(
        private SignatureAlgorithmsInterface $algorithms,
        private ClientAuthenticationMethodsInterface $methods,
        private ServedGrantsInterface $grants,
        private ServedAccessTokenShapesInterface $shapes,
        private CertificateReaderInterface $certificates,
        private KeyEncryptionAlgorithmsInterface $keyEncryption,
        private ContentEncryptionAlgorithmsInterface $contentEncryption,
        private ServedDeliveryModesInterface $deliveryModes,
        private PresentedTokenTypesInterface $tokenTypes,
        private ServedAuthorizationDetailTypesInterface $authorizationDetailTypes,
        private AssignedSubjectTypesInterface $subjects,
        private JweEncrypterInterface $encrypter,
    ) {
    }

    /**
     * @return list<string>
     */
    public function unknownIn(ClientMetadata $metadata): array
    {
        return array_values(array_filter(
            $metadata->members(),
            static fn (string $member): bool => ! in_array($member, self::MEMBERS, true) && self::taggedOf($member) === null,
        ));
    }

    /**
     * RFC 7591 §2.2
     *
     * @return array{string, string}|null the member and its language tag
     */
    private static function taggedOf(string $member): ?array
    {
        $parts = explode('#', $member, 2);
        if (count($parts) !== 2 || ! in_array($parts[0], self::HUMAN_READABLE, true) || ! LanguageTag::isWellFormed($parts[1])) {
            return null;
        }

        return [$parts[0], $parts[1]];
    }

    /**
     * @throws UnreadableClientMetadataException
     */
    public function read(string $clientId, ClientMetadata $metadata, bool $secretIsHeld = false): ClientRegistration
    {
        return $this->readWithWhatItProvisions($clientId, $metadata, $secretIsHeld)->registration;
    }

    /**
     * RFC 7591 §3.2.1, RFC 7592 §3
     *
     * A boolean left out that the provider takes as false is not provisioned: the specification of each reads an omitted
     * one as false.
     *
     * @throws UnreadableClientMetadataException
     */
    public function readWithWhatItProvisions(string $clientId, ClientMetadata $metadata, bool $secretIsHeld = false): ProvisionedRegistration
    {
        $provisioned = new ProvisionedMembers();
        $unknown = $this->unknownIn($metadata);
        if ($unknown !== []) {
            throw new InvalidClientMetadataException(
                null,
                null,
                sprintf('The client "%s" has unknown keys: %s.', $clientId, implode(', ', $unknown)),
            );
        }

        $method = $this->method($clientId, $metadata, $provisioned);
        $redirectUris = $this->redirectUris($clientId, 'redirect_uris', $metadata);
        $grantTypes = $this->grantTypes($clientId, $metadata);
        $tokenExchange = $this->tokenExchange($clientId, $metadata);
        $this->assertGrantsHoldWithTheRest(
            $clientId,
            $grantTypes,
            $redirectUris,
            $method,
            $tokenExchange,
            $this->responseTypes($clientId, $metadata, $grantTypes, $provisioned),
        );

        $idToken = ResponseFormat::signed(
            $this->algorithm($clientId, 'id_token_signed_response_alg', $metadata, $provisioned),
            $this->encryption($clientId, 'id_token', $metadata, $provisioned),
        );
        $authorizationResponse = ResponseFormat::signed(
            $this->algorithm($clientId, 'authorization_signed_response_alg', $metadata, $provisioned),
            $this->encryption($clientId, 'authorization', $metadata, $provisioned),
        );
        $userInfoEncryption = $this->encryption($clientId, 'userinfo', $metadata, $provisioned);
        $userInfo = $metadata->has('userinfo_signed_response_alg')
            ? ResponseFormat::signed($this->algorithm($clientId, 'userinfo_signed_response_alg', $metadata, $provisioned), $userInfoEncryption)
            : ResponseFormat::unsigned($userInfoEncryption);
        // Unnamed, the algorithm is chosen when the response is signed among the keys the tenant holds, RS256 when it holds
        // one and the first it holds otherwise (IntrospectionResponseIssuer): no fixed value is provisioned for it.
        $introspectionResponse = ResponseFormat::signed(
            $metadata->has('introspection_signed_response_alg')
                ? $this->algorithm($clientId, 'introspection_signed_response_alg', $metadata, $provisioned)
                : null,
            $this->encryption($clientId, 'introspection', $metadata, $provisioned),
        );

        $jwks = $this->jwks($clientId, $metadata);
        $this->flag($clientId, 'require_auth_time', $metadata);
        // A request object is read whatever it is encrypted with (OIDC Registration §2): this is checked, not kept.
        $this->encryptionUnder($clientId, 'request_object_encryption_alg', 'request_object_encryption_enc', $metadata, $provisioned);
        $this->flag($clientId, 'backchannel_user_code_parameter', $metadata);

        try {
            $registration = new ClientRegistration(
                $clientId,
                $this->presentation($clientId, $metadata, $redirectUris, $provisioned),
                $method,
                $secretIsHeld,
                $redirectUris,
                $this->accessTokenShape($clientId, $metadata, $provisioned),
                $this->redirectUris($clientId, 'post_logout_redirect_uris', $metadata),
                $grantTypes,
                $this->scopes($clientId, $metadata, $provisioned),
                $this->flag($clientId, 'requires_consent', $metadata, true),
                $idToken,
                $this->flag($clientId, 'requires_pkce', $metadata, true),
                $this->clientUri($clientId, 'backchannel_logout_uri', $metadata),
                $this->flag($clientId, 'backchannel_logout_session_required', $metadata),
                $this->clientUri($clientId, 'frontchannel_logout_uri', $metadata),
                $this->flag($clientId, 'frontchannel_logout_session_required', $metadata),
                $jwks,
                $this->clientUri($clientId, 'jwks_uri', $metadata),
                $this->certificateIdentity($clientId, $metadata),
                $this->flag($clientId, 'require_pushed_authorization_requests', $metadata),
                $this->requestObjectSigning($clientId, $metadata),
                $this->requestUris($clientId, $metadata),
                $authorizationResponse,
                $userInfo,
                $this->flag($clientId, 'require_sender_constrained_tokens', $metadata),
                $this->flag($clientId, 'require_signed_request_object', $metadata),
                $this->resources($clientId, $metadata),
                $this->deliveryMode($clientId, $metadata),
                $this->clientUri($clientId, 'backchannel_client_notification_endpoint', $metadata),
                $tokenExchange,
                $this->mayAct($clientId, $metadata),
                $this->authorizationDetailsTypes($clientId, $metadata),
                $this->certificateBoundTokens($clientId, $metadata, $method, $provisioned),
                $this->subjectType($clientId, $metadata, $provisioned),
                $this->clientUri($clientId, 'sector_identifier_uri', $metadata),
                $this->initiateLoginUri($clientId, $metadata),
                $this->plainText($clientId, 'software_id', $metadata, PlainText::MAX_LENGTH),
                $this->plainText($clientId, 'software_version', $metadata, PlainText::MAX_LENGTH),
                $this->flag($clientId, 'dpop_bound_access_tokens', $metadata),
                $introspectionResponse,
                $this->applicationType($clientId, $metadata, $provisioned),
                $this->assertionSigningAlgorithm($clientId, $metadata),
                $this->defaultMaxAge($clientId, $metadata),
                $this->defaultAcrValues($clientId, $metadata),
                $metadata->has('backchannel_authentication_request_signing_alg')
                    ? $this->algorithm($clientId, 'backchannel_authentication_request_signing_alg', $metadata, $provisioned)
                    : null,
            );
        } catch (InvalidArgumentException $exception) {
            throw $exception instanceof UnreadableClientMetadataException
                ? $exception
                : self::keeping($exception);
        }

        foreach ([$idToken, $userInfo, $authorizationResponse, $introspectionResponse] as $format) {
            $this->assertAddressable($clientId, $format, $jwks);
        }
        $this->assertSignable($registration);
        $this->subjects->assertAssignable($registration);
        foreach ($metadata->provisioned() as $member => $value) {
            $provisioned->record($member, $value);
        }

        return new ProvisionedRegistration($registration, MembersOfTheDeployment::without($provisioned->members()));
    }

    /**
     * @param list<RedirectUri> $redirectUris
     */
    private function presentation(string $clientId, ClientMetadata $metadata, array $redirectUris, ProvisionedMembers $provisioned): ClientPresentation
    {
        [$name, $names] = $this->variants($clientId, 'client_name', $metadata, function (string $variant) use ($clientId, $metadata): ?string {
            $name = $this->plainText($clientId, $variant, $metadata, self::MAX_NAME_LENGTH);
            if ($name === '' && $variant !== 'client_name') {
                throw new InvalidClientMetadataException(
                    $variant,
                    $metadata->sourceOf($variant),
                    sprintf('The %s option of the client "%s" is a name, and no name is empty.', $variant, $clientId),
                );
            }

            return $name;
        });
        if (! $metadata->has('client_name') && self::tagsOf('client_name', $metadata) === []) {
            // Not for a client named in a language: sent back, this name would be its own beside what an authority signed,
            // which overriddenIn() leaves out at every replacement.
            $provisioned->record('client_name', $clientId);
        }

        return new ClientPresentation(
            new LanguageTagged($name ?? $clientId, $names),
            $this->pages($clientId, 'client_uri', $metadata, $redirectUris),
            $this->pages($clientId, 'logo_uri', $metadata, $redirectUris),
            $this->pages($clientId, 'policy_uri', $metadata, $redirectUris),
            $this->pages($clientId, 'tos_uri', $metadata, $redirectUris),
            $this->contacts($clientId, $metadata),
        );
    }

    /**
     * @param list<RedirectUri> $redirectUris
     *
     * @throws UnreadableClientMetadataException
     *
     * @return LanguageTagged<ClientUri|null>
     */
    private function pages(string $clientId, string $member, ClientMetadata $metadata, array $redirectUris): LanguageTagged
    {
        [$page, $pages] = $this->variants(
            $clientId,
            $member,
            $metadata,
            fn (string $variant): ?ClientUri => $this->page($clientId, $variant, $metadata, $redirectUris),
        );

        return new LanguageTagged($page, $pages);
    }

    /**
     * RFC 7591 §2, §2.2, §3.2.1, decision 0009
     *
     * The member and each "<member>#<tag>", each read as the member is read, counted before any is read. Once a source
     * that is not the client's own word carries one of them, every one the client sent itself is ignored, whatever its
     * tag, as a requested value the provider replaces: what a deployment declared or an authority signed is what the
     * client is. This goes beyond the precedence a statement has over the same member name (RFC 7591 §2, §3.1.1),
     * each tagged member being a name of its own.
     *
     * @template T of string|ClientUri
     *
     * @param callable(string): (T|null) $read
     *
     * @throws UnreadableClientMetadataException
     *
     * @return array{T|null, array<string, T>} the value without a tag, then the values keyed by tag
     */
    private function variants(string $clientId, string $member, ClientMetadata $metadata, callable $read): array
    {
        $tags = self::tagsOf($member, $metadata);
        if (count($tags) > self::MOST_VALUES) {
            throw new InvalidClientMetadataException(
                $member,
                $metadata->sourceOf(array_key_first($tags)),
                sprintf('The client "%s" registers its %s in %d languages at most.', $clientId, $member, self::MOST_VALUES),
            );
        }
        $vouched = self::isVouchedFor([$member, ...array_keys($tags)], $metadata);
        $heard = static fn (string $variant): bool => ! $vouched || ! $metadata->isSelfAsserted($variant);

        $values = [];
        $seen = [];
        foreach ($tags as $variant => $tag) {
            if (! $heard($variant)) {
                continue;
            }
            if (in_array($tag, $seen, true)) {
                throw new InvalidClientMetadataException(
                    $variant,
                    $metadata->sourceOf($variant),
                    sprintf(
                        'The client "%s" registers its %s in the language "%s" twice, a tag being compared without case (RFC 7591 section 2.2).',
                        $clientId,
                        $member,
                        $tag,
                    ),
                );
            }
            $seen[] = $tag;
            $value = $read($variant);
            if ($value !== null) {
                $values[$tag] = $value;
            }
        }

        return [$heard($member) ? $read($member) : null, $values];
    }

    /**
     * RFC 7591 §2, §3.2.1, decision 0009
     *
     * The variants a client sent itself of a member that a deployment declares or an authority signs, which a reading
     * ignores beyond the precedence a statement has over the same member name (RFC 7591 §3.1.1).
     *
     * @return list<string>
     */
    public function overriddenIn(ClientMetadata $metadata): array
    {
        $overridden = [];
        foreach (self::HUMAN_READABLE as $member) {
            $variants = [$member, ...array_keys(self::tagsOf($member, $metadata))];
            if (! self::isVouchedFor($variants, $metadata)) {
                continue;
            }
            foreach ($variants as $variant) {
                if ($metadata->has($variant) && $metadata->isSelfAsserted($variant)) {
                    $overridden[] = $variant;
                }
            }
        }

        return $overridden;
    }

    /**
     * @return array<string, string> the tag in lower case of each "<member>#<tag>" a source carries, by variant
     */
    private static function tagsOf(string $member, ClientMetadata $metadata): array
    {
        $tags = [];
        foreach ($metadata->members() as $variant) {
            $tagged = self::taggedOf($variant);
            if ($tagged !== null && $tagged[0] === $member && $metadata->has($variant)) {
                $tags[$variant] = strtolower($tagged[1]);
            }
        }

        return $tags;
    }

    /**
     * @param list<string> $variants
     */
    private static function isVouchedFor(array $variants, ClientMetadata $metadata): bool
    {
        return array_any($variants, static fn (string $variant): bool => $metadata->has($variant) && ! $metadata->isSelfAsserted($variant));
    }

    /**
     * RFC 7591 §5
     *
     * A page a client says it publishes is shown on the scheme and host of one of its redirection URIs, where the code
     * goes back, and read as none elsewhere; a deployment that declares the client, or an authority that attests it, is
     * believed wherever it puts the page.
     *
     * @param list<RedirectUri> $redirectUris
     *
     * @throws UnreadableClientMetadataException
     */
    private function page(string $clientId, string $member, ClientMetadata $metadata, array $redirectUris): ?ClientUri
    {
        $uri = $this->clientUri($clientId, $member, $metadata);

        return $uri === null || self::isShown($member, $uri, $metadata, $redirectUris) ? $uri : null;
    }

    /**
     * RFC 7591 §5
     *
     * @throws UnreadableClientMetadataException when a redirect URI does not read
     *
     * @return list<string> the pages the client registers itself that are read as absent, in any language
     */
    public function unshownPagesIn(string $clientId, ClientMetadata $metadata): array
    {
        $redirectUris = $this->redirectUris($clientId, 'redirect_uris', $metadata);
        $unshown = [];
        foreach (self::PAGES as $member) {
            foreach ([$member, ...array_keys(self::tagsOf($member, $metadata))] as $variant) {
                try {
                    $uri = $this->clientUri($clientId, $variant, $metadata);
                } catch (UnreadableClientMetadataException) {
                    // The reading of the registration refuses it with its reason.
                    continue;
                }
                if ($uri !== null && ! self::isShown($variant, $uri, $metadata, $redirectUris)) {
                    $unshown[] = $variant;
                }
            }
        }

        return $unshown;
    }

    /**
     * @param list<RedirectUri> $redirectUris
     */
    private static function isShown(string $member, ClientUri $uri, ClientMetadata $metadata, array $redirectUris): bool
    {
        return (
            ! $metadata->isSelfAsserted($member) || array_any($redirectUris, static fn (RedirectUri $redirectUri): bool => $redirectUri->sharesTheHostOf($uri))
        );
    }

    private function scopes(string $clientId, ClientMetadata $metadata, ProvisionedMembers $provisioned): Scopes
    {
        $scope = $this->text($clientId, 'scope', $metadata);
        if ($scope === null) {
            $scopes = new Scopes([Scope::openid()]);
            $provisioned->record('scope', (string) $scopes);

            return $scopes;
        }

        try {
            return Scopes::parse($scope);
        } catch (InvalidArgumentException $exception) {
            throw self::keeping($exception, 'scope', $metadata->sourceOf('scope'));
        }
    }

    /**
     * RFC 7591 §2: left out, the response type is code, for a client the user is sent back to.
     *
     * @param list<GrantTypeName> $grantTypes
     *
     * @return list<string>
     */
    private function responseTypes(string $clientId, ClientMetadata $metadata, array $grantTypes, ProvisionedMembers $provisioned): array
    {
        $registered = $this->stringList($clientId, 'response_types', $metadata);
        foreach ($registered as $name) {
            if ($name !== ResponseTypeNames::CODE) {
                throw $this->oneOf($clientId, 'response_types', $metadata, [ResponseTypeNames::CODE]);
            }
        }
        if (! $metadata->has('response_types') && $this->sendingTheUserBack($grantTypes) !== null) {
            $provisioned->record('response_types', [ResponseTypeNames::CODE]);
        }

        return $registered;
    }

    /**
     * @param list<GrantTypeName> $registered
     */
    private function sendingTheUserBack(array $registered): ?GrantTypeName
    {
        return array_find($this->grants->sendingTheUserToTheClient(), self::among($registered));
    }

    /**
     * @param list<GrantTypeName> $registered
     *
     * @return Closure(GrantTypeName): bool
     */
    private static function among(array $registered): Closure
    {
        return static fn (GrantTypeName $grantType): bool => array_any(
            $registered,
            static fn (GrantTypeName $one): bool => $one->equals($grantType),
        );
    }

    /**
     * OIDC Registration §2, OIDC Core §3.1.2.1
     *
     * @throws InvalidClientMetadataException
     *
     * @return int<0, max>|null
     */
    private function defaultMaxAge(string $clientId, ClientMetadata $metadata): ?int
    {
        $option = 'default_max_age';
        if (! $metadata->has($option)) {
            return null;
        }
        $seconds = $metadata->value($option);
        if (! is_int($seconds) || $seconds < 0 || $seconds > RequestedInteraction::LONGEST_MAX_AGE) {
            throw new InvalidClientMetadataException(
                $option,
                $metadata->sourceOf($option),
                sprintf(
                    'The %s option of the client "%s" must be a number of seconds, an integer from 0 to %d (OIDC Registration section 2).',
                    $option,
                    $clientId,
                    RequestedInteraction::LONGEST_MAX_AGE,
                ),
            );
        }

        return $seconds;
    }

    /**
     * OIDC Registration §2
     *
     * @throws InvalidClientMetadataException
     *
     * @return list<string>
     */
    private function defaultAcrValues(string $clientId, ClientMetadata $metadata): array
    {
        $option = 'default_acr_values';
        $values = $this->stringList($clientId, $option, $metadata);
        if (in_array('', $values, true)) {
            throw new InvalidClientMetadataException(
                $option,
                $metadata->sourceOf($option),
                sprintf('The %s option of the client "%s" names no empty acr value (OIDC Registration section 2).', $option, $clientId),
            );
        }

        return $values;
    }

    /**
     * @return non-empty-string|null
     */
    private function subjectType(string $clientId, ClientMetadata $metadata, ProvisionedMembers $provisioned): ?string
    {
        $name = $this->text($clientId, 'subject_type', $metadata);
        $assigned = $this->subjects->assignedSubjectTypes();
        if ($name === null) {
            $provisioned->record('subject_type', $assigned[0]);

            return null;
        }
        if (! in_array($name, $assigned, true)) {
            throw $this->oneOf($clientId, 'subject_type', $metadata, $assigned);
        }

        return $name;
    }

    /**
     * RFC 7591 §3.2.1
     *
     * An algorithm left unnamed is the default one, provisioned: a replacement that sends it back keeps it as the client's
     * own (RFC 7592 §2.2).
     */
    private function algorithm(string $clientId, string $option, ClientMetadata $metadata, ProvisionedMembers $provisioned): SignatureAlgorithmInterface
    {
        $name = $this->text($clientId, $option, $metadata);
        if ($name === null) {
            $default = $this->algorithms->defaultAlgorithm();
            $provisioned->record($option, $default->name());

            return $default;
        }
        try {
            return $this->algorithms->named($name);
        } catch (UnsupportedAlgorithmException $exception) {
            throw $this->oneOf($clientId, $option, $metadata, AlgorithmNames::of($this->algorithms->all()), $exception);
        }
    }

    private function encryption(string $clientId, string $prefix, ClientMetadata $metadata, ProvisionedMembers $provisioned): ?ResponseEncryption
    {
        return $this->encryptionUnder($clientId, $prefix . '_encrypted_response_alg', $prefix . '_encrypted_response_enc', $metadata, $provisioned);
    }

    /**
     * OIDC Registration §2, JARM §3, RFC 9701 §6
     *
     * The response documents and the request objects alike: an "enc" needs its "alg", and an "alg" alone takes the
     * default "enc" its section names, when the provider is wired with it.
     */
    private function encryptionUnder(
        string $clientId,
        string $algorithmOption,
        string $methodOption,
        ClientMetadata $metadata,
        ProvisionedMembers $provisioned,
    ): ?ResponseEncryption {
        $algorithmName = $this->text($clientId, $algorithmOption, $metadata);
        $registeredMethod = $this->text($clientId, $methodOption, $metadata);
        if ($algorithmName === null && $registeredMethod === null) {
            return null;
        }
        if ($algorithmName === null) {
            throw new InvalidClientMetadataException(
                $algorithmOption,
                $metadata->sourceOf($methodOption),
                sprintf(
                    'The client "%s" registers %s without %s, which names the key a document is encrypted to (OIDC Registration section 2).',
                    $clientId,
                    $methodOption,
                    $algorithmOption,
                ),
            );
        }
        try {
            $algorithm = $this->keyEncryption->named($algorithmName);
        } catch (UnsupportedAlgorithmException $exception) {
            throw $this->oneOf($clientId, $algorithmOption, $metadata, AlgorithmNames::of($this->keyEncryption->all()), $exception);
        }

        try {
            $method = $this->contentEncryption->named($registeredMethod ?? self::DEFAULT_CONTENT_ENCRYPTION);
        } catch (UnsupportedAlgorithmException $exception) {
            if ($registeredMethod !== null) {
                throw $this->oneOf($clientId, $methodOption, $metadata, AlgorithmNames::of($this->contentEncryption->all()), $exception);
            }

            throw new InvalidClientMetadataException(
                $methodOption,
                $metadata->sourceOf($algorithmOption),
                sprintf(
                    'The client "%s" registers %s without %s, whose default %s this provider is not wired with: register one of: %s.',
                    $clientId,
                    $algorithmOption,
                    $methodOption,
                    self::DEFAULT_CONTENT_ENCRYPTION,
                    implode(', ', AlgorithmNames::of($this->contentEncryption->all())),
                ),
                $exception,
            );
        }

        if ($registeredMethod === null) {
            $provisioned->record($methodOption, $method->name());
        }

        return new ResponseEncryption($algorithm, $method);
    }

    /**
     * A set behind a "jwks_uri" is read only when a document is minted, so only an inline set is checked here.
     */
    private function assertAddressable(string $clientId, ResponseFormat $format, ?ClientJwks $jwks): void
    {
        $encryption = $format->encryption;
        if ($encryption === null || $jwks === null) {
            return;
        }
        $recipient = $jwks->encryptionKeyFor($encryption->algorithm);
        if ($recipient !== null) {
            try {
                $this->encrypter->assertReceives($recipient, $encryption);
            } catch (ClientKeysUnavailableException $exception) {
                throw new InvalidClientMetadataException(
                    'jwks',
                    null,
                    sprintf(
                        'The client "%s" registers a response encrypted under "%s" to a key of its "jwks" that cannot receive one: its curve, its point or its size is not one the algorithm takes (RFC 7518 section 4).',
                        $clientId,
                        $encryption->algorithm->name(),
                    ),
                    $exception,
                );
            }

            return;
        }

        throw new InvalidClientMetadataException(
            'jwks',
            null,
            sprintf(
                'The client "%s" registers a response encrypted under "%s" but publishes no key it can be addressed to: its "jwks" holds no %s key that is not reserved for signing.',
                $clientId,
                $encryption->algorithm->name(),
                $encryption->algorithm->keyType(),
            ),
        );
    }

    /**
     * OIDC Registration §2
     *
     * A set behind a "jwks_uri" is read only when an assertion is verified, so only an inline set is checked here.
     *
     * @throws InvalidClientMetadataException
     */
    private function assertSignable(ClientRegistration $registration): void
    {
        $name = $registration->assertionSigningAlgorithm;
        $jwks = $registration->jwks;
        if ($name === null || $jwks === null || ! $registration->authenticationMethod instanceof AssertionMethodInterface) {
            return;
        }
        $algorithm = array_find($this->algorithms->all(), static fn (SignatureAlgorithmInterface $one): bool => $one->name() === $name);
        if ($algorithm === null || $jwks->verifiesUnder($algorithm)) {
            return;
        }

        throw new InvalidClientMetadataException(
            'jwks',
            null,
            sprintf(
                'The client "%s" signs its assertions under "%s" and publishes no key that verifies one: its "jwks" holds no %s key that is not reserved for encryption or for another algorithm (OIDC Registration section 2).',
                $registration->clientId,
                $name,
                $algorithm->keyType(),
            ),
        );
    }

    /**
     * What an initial access token gives, read as the registration of each client it registers reads it, so that a token
     * that gives what this provider cannot serve is never issued.
     *
     * @throws UnreadableClientMetadataException
     */
    public function assertGivable(string $tokenName, GrantedMembers $granted): void
    {
        $metadata = new ClientMetadata([$granted]);
        $this->resources($tokenName, $metadata);
        $this->accessTokenShape($tokenName, $metadata);
        $this->flag($tokenName, 'require_sender_constrained_tokens', $metadata);
        $this->tokenExchange($tokenName, $metadata);
        $this->mayAct($tokenName, $metadata);
    }

    /**
     * @throws UnreadableClientMetadataException
     */
    public function authenticationMethodOf(string $clientId, ClientMetadata $metadata): ClientAuthenticationMethodInterface
    {
        return $this->method($clientId, $metadata, new ProvisionedMembers());
    }

    /**
     * @throws UnreadableClientMetadataException
     */
    private function method(string $clientId, ClientMetadata $metadata, ProvisionedMembers $provisioned): ClientAuthenticationMethodInterface
    {
        $wired = $this->methods->clientAuthenticationMethods();

        return $this->named($clientId, 'token_endpoint_auth_method', $metadata, $wired, MethodNames::of($wired), $provisioned);
    }

    /**
     * OIDC Registration §2
     *
     * @throws UnreadableClientMetadataException
     */
    private function applicationType(string $clientId, ClientMetadata $metadata, ProvisionedMembers $provisioned): ApplicationTypeInterface
    {
        $types = ApplicationTypes::all();

        return $this->named(
            $clientId,
            'application_type',
            $metadata,
            $types,
            array_map(static fn (ApplicationTypeInterface $type): string => $type->name(), $types),
            $provisioned,
        );
    }

    /**
     * OIDC Registration §2
     *
     * Held to what the provider announces; whether the method of the client takes it is a rule of the registration.
     *
     * @throws UnreadableClientMetadataException
     *
     * @return non-empty-string|null
     */
    private function assertionSigningAlgorithm(string $clientId, ClientMetadata $metadata): ?string
    {
        $option = 'token_endpoint_auth_signing_alg';
        $name = $this->text($clientId, $option, $metadata);
        if ($name === null) {
            return null;
        }
        $announced = AssertionAlgorithmNames::of($this->methods->clientAuthenticationMethods());

        return (
            array_find($announced, static fn (string $algorithm): bool => $algorithm === $name) ?? throw $this->oneOf(
                $clientId,
                $option,
                $metadata,
                $announced === [] ? ['none: this provider is wired with no client authentication method that signs an assertion'] : $announced,
            )
        );
    }

    private function accessTokenShape(string $clientId, ClientMetadata $metadata, ?ProvisionedMembers $provisioned = null): AccessTokenShapeInterface
    {
        $wired = $this->shapes->servedAccessTokenShapes();

        return $this->named($clientId, 'access_token_format', $metadata, $wired, ShapeNames::of($wired), $provisioned);
    }

    /**
     * The wired one the client registered by name, or the first when it registered none.
     *
     * @template T of object
     *
     * @param non-empty-list<T> $wired
     * @param non-empty-list<string> $names in the order of $wired
     *
     * @throws UnreadableClientMetadataException
     *
     * @return T
     */
    private function named(
        string $clientId,
        string $option,
        ClientMetadata $metadata,
        array $wired,
        array $names,
        ?ProvisionedMembers $provisioned = null,
    ): object {
        $name = $this->text($clientId, $option, $metadata);
        if ($name === null) {
            $provisioned?->record($option, $names[0]);

            return $wired[0];
        }
        $at = array_search($name, $names, true);

        return $at === false ? throw $this->oneOf($clientId, $option, $metadata, $names) : $wired[$at];
    }

    /**
     * @throws UnreadableClientMetadataException
     *
     * @return list<GrantTypeName>
     */
    private function grantTypes(string $clientId, ClientMetadata $metadata): array
    {
        $served = $this->grants->servedGrantTypes();
        $registered = [];
        foreach ($this->stringList($clientId, 'grant_types', $metadata) as $name) {
            $grantType = array_find($served, static fn (GrantTypeName $wired): bool => $wired->value === $name);
            if ($grantType === null) {
                throw $this->oneOf($clientId, 'grant_types', $metadata, GrantNames::of($served));
            }
            $registered[] = $grantType;
        }

        $isRegistered = self::among($registered);
        $spends = array_find($this->grants->spendingRefreshTokens(), $isRegistered);
        if ($spends !== null && ! array_any($this->grants->issuingRefreshTokens(), $isRegistered)) {
            throw new InvalidClientMetadataException(
                'grant_types',
                $metadata->sourceOf('grant_types'),
                sprintf(
                    'The client "%s" cannot spend with "%s" a refresh token it has no way to obtain: register it for one of: %s.',
                    $clientId,
                    $spends->value,
                    implode(', ', GrantNames::of($this->grants->issuingRefreshTokens())),
                ),
            );
        }

        return $registered;
    }

    /**
     * RFC 6749 §2.1, §3.1.2.2, OIDC Registration §2
     *
     * @param list<GrantTypeName> $registered
     * @param list<RedirectUri> $redirectUris
     * @param list<string> $responseTypes
     *
     * @throws UnreadableClientMetadataException
     */
    private function assertGrantsHoldWithTheRest(
        string $clientId,
        array $registered,
        array $redirectUris,
        ClientAuthenticationMethodInterface $method,
        ?TokenExchange $tokenExchange,
        array $responseTypes,
    ): void {
        if ($registered === []) {
            // A client that registers no grant is refused by the registration itself.
            return;
        }
        $isRegistered = self::among($registered);
        $sendsTheUser = $this->sendingTheUserBack($registered);
        if ($sendsTheUser !== null && $redirectUris === []) {
            throw new InvalidRedirectUriException(
                'redirect_uris',
                null,
                sprintf(
                    'The client "%s" is registered for "%s", whose flow sends the user back to it, and therefore registers at least one redirect URI (RFC 6749 section 3.1.2.2).',
                    $clientId,
                    $sendsTheUser->value,
                ),
            );
        }
        if ($sendsTheUser === null && $redirectUris !== []) {
            throw new InvalidRedirectUriException(
                'redirect_uris',
                null,
                sprintf(
                    'The client "%s" registers redirect URIs and no grant that would send the user to one: register one of: %s.',
                    $clientId,
                    implode(', ', GrantNames::of($this->grants->sendingTheUserToTheClient())),
                ),
            );
        }
        if ($sendsTheUser === null && $responseTypes !== []) {
            throw new InvalidClientMetadataException(
                'response_types',
                null,
                sprintf(
                    'The client "%s" registers the response type "%s" and no grant that would answer with one: register one of: %s (OIDC Registration section 2).',
                    $clientId,
                    $responseTypes[0],
                    implode(', ', GrantNames::of($this->grants->sendingTheUserToTheClient())),
                ),
            );
        }
        $exchanges = array_find($this->grants->exchangingTokens(), $isRegistered);
        if ($exchanges !== null && $tokenExchange === null) {
            throw new InvalidClientMetadataException(
                'token_exchange',
                null,
                sprintf(
                    'The client "%s" is registered for "%s", which turns a token into another token, and therefore declares under "token_exchange" what it may present and what it may ask for (RFC 8693 section 2.1).',
                    $clientId,
                    $exchanges->value,
                ),
            );
        }
        if ($exchanges === null && $tokenExchange !== null) {
            throw new InvalidClientMetadataException(
                'token_exchange',
                null,
                sprintf(
                    'The client "%s" declares a token_exchange and no grant that would exchange anything: register one of: %s.',
                    $clientId,
                    implode(', ', GrantNames::of($this->grants->exchangingTokens())),
                ),
            );
        }
        if ($exchanges !== null) {
            self::asASubject($clientId);
        }
        $authenticated = array_find($this->grants->requiringClientAuthentication(), $isRegistered);
        if ($authenticated !== null && ! $method->authenticatesClient()) {
            throw new InvalidClientMetadataException(
                'token_endpoint_auth_method',
                null,
                sprintf(
                    'The client "%s" is registered for "%s", which requires client authentication, and authenticates with %s, which proves nothing (RFC 6749 section 2.1).',
                    $clientId,
                    $authenticated->value,
                    $method->name(),
                ),
            );
        }
        if (array_find($this->grants->actingForTheClientItself(), $isRegistered) !== null) {
            self::asASubject($clientId);
        }
    }

    /**
     * RFC 8693 §4.1, §4.4
     *
     * @throws UnreadableClientMetadataException
     */
    private static function asASubject(string $clientId): void
    {
        try {
            ClientSubject::ofIdentifier($clientId);
        } catch (InvalidArgumentException $exception) {
            throw self::keeping($exception);
        }
    }

    /**
     * RFC 8693 §2.1
     *
     * @throws UnreadableClientMetadataException
     */
    private function tokenExchange(string $clientId, ClientMetadata $metadata): ?TokenExchange
    {
        if (! $metadata->has('token_exchange')) {
            return null;
        }
        $declared = $metadata->value('token_exchange');
        $source = $metadata->sourceOf('token_exchange');
        if (! is_array($declared)) {
            throw new InvalidClientMetadataException(
                'token_exchange',
                $source,
                sprintf('The token_exchange option of the client "%s" must be a map (RFC 8693 section 2.1).', $clientId),
            );
        }
        /** @var array<string, mixed> $declared */
        $unknown = array_diff(array_keys($declared), ['subject_token_types', 'may_act_for_a_user']);
        if ($unknown !== []) {
            throw new InvalidClientMetadataException(
                'token_exchange',
                $source,
                sprintf('The token_exchange option of the client "%s" has unknown keys: %s.', $clientId, implode(', ', $unknown)),
            );
        }
        $inside = new ClientMetadata([new NestedMembers($source, $declared)]);
        $wired = array_map(static fn (TokenTypeIdentifier $type): string => $type->value, $this->tokenTypes->presentedTokenTypes());
        $types = [];
        foreach ($this->stringList($clientId, 'subject_token_types', $inside) as $name) {
            if (! in_array($name, $wired, true)) {
                throw new InvalidClientMetadataException(
                    'token_exchange',
                    $source,
                    sprintf(
                        'The client "%s" may present a "%s", which this provider does not read; the wired token types are %s (RFC 8693 section 3).',
                        $clientId,
                        $name,
                        implode(', ', $wired),
                    ),
                );
            }
            $types[] = new TokenTypeIdentifier($name);
        }
        if ($types === []) {
            throw new InvalidClientMetadataException(
                'token_exchange',
                $source,
                sprintf(
                    'The client "%s" registers at least one subject_token_types, among %s (RFC 8693 section 2.1).',
                    $clientId,
                    implode(', ', $wired),
                ),
            );
        }

        return new TokenExchange($types, $this->flag($clientId, 'may_act_for_a_user', $inside));
    }

    /**
     * RFC 8693 §4.4
     *
     * @throws UnreadableClientMetadataException
     */
    private function mayAct(string $clientId, ClientMetadata $metadata): ?MayAct
    {
        $subject = $this->text($clientId, 'may_act', $metadata);
        if ($subject === null) {
            return null;
        }
        try {
            return new MayAct(new Subject($subject));
        } catch (CoreInvalidArgumentException $exception) {
            throw new InvalidClientMetadataException(
                'may_act',
                $metadata->sourceOf('may_act'),
                sprintf('The may_act option of the client "%s" names a subject (OIDC Core section 2).', $clientId),
                $exception,
            );
        }
    }

    /**
     * RFC 8705 §2.1.2
     *
     * @throws UnreadableClientMetadataException
     */
    private function certificateIdentity(string $clientId, ClientMetadata $metadata): ?CertificateIdentityInterface
    {
        $registration = [];
        foreach (CertificateIdentities::NAMES as $key) {
            $registration[$key] = $this->text($clientId, $key, $metadata);
        }
        $subjectDn = $registration[CertificateIdentities::SUBJECT_DN];
        if ($subjectDn !== null) {
            try {
                $registration[CertificateIdentities::SUBJECT_DN] = $this->certificates->distinguishedName($subjectDn);
            } catch (UnreadableCertificateException $exception) {
                throw new InvalidClientMetadataException(
                    CertificateIdentities::SUBJECT_DN,
                    $metadata->sourceOf(CertificateIdentities::SUBJECT_DN),
                    sprintf('The %s option of the client "%s" must be a distinguished name of RFC 4514.', CertificateIdentities::SUBJECT_DN, $clientId),
                    $exception,
                );
            }
        }

        try {
            return CertificateIdentities::fromRegistration($registration);
        } catch (InvalidArgumentException $exception) {
            throw self::keeping($exception);
        }
    }

    /**
     * A request object is read unsigned only when the client registered "none", never by default.
     *
     * @throws UnreadableClientMetadataException
     */
    private function requestObjectSigning(string $clientId, ClientMetadata $metadata): RequestObjectSigningInterface
    {
        $name = $this->text($clientId, 'request_object_signing_alg', $metadata);
        if ($name === null) {
            return new AnyRegisteredAlgorithm();
        }
        if ($name === UnsignedRequestObjects::ALGORITHM) {
            return new UnsignedRequestObjects();
        }
        try {
            return new OneRegisteredAlgorithm($this->algorithms->named($name));
        } catch (UnsupportedAlgorithmException $exception) {
            throw new InvalidClientMetadataException(
                'request_object_signing_alg',
                $metadata->sourceOf('request_object_signing_alg'),
                sprintf(
                    'The request_object_signing_alg option of the client "%s" must be "%s" or one of: %s.',
                    $clientId,
                    UnsignedRequestObjects::ALGORITHM,
                    implode(', ', AlgorithmNames::of($this->algorithms->all())),
                ),
                $exception,
            );
        }
    }

    /**
     * @throws UnreadableClientMetadataException
     */
    private function jwks(string $clientId, ClientMetadata $metadata): ?ClientJwks
    {
        if (! $metadata->has('jwks')) {
            return null;
        }
        $jwks = $metadata->value('jwks');
        $source = $metadata->sourceOf('jwks');
        if (! is_array($jwks)) {
            throw new InvalidClientMetadataException(
                'jwks',
                $source,
                sprintf('The jwks option of the client "%s" must be a JWK Set (RFC 7517 section 5).', $clientId),
            );
        }

        try {
            return ClientJwks::fromDocument($jwks);
        } catch (InvalidArgumentException $exception) {
            throw self::keeping($exception, 'jwks', $source);
        }
    }

    /**
     * CIBA Core §4, §7.1
     *
     * No default: a client that registers no mode is a client of another flow.
     *
     * @throws UnreadableClientMetadataException
     */
    private function deliveryMode(string $clientId, ClientMetadata $metadata): ?DeliveryModeInterface
    {
        $name = $this->text($clientId, 'backchannel_token_delivery_mode', $metadata);
        if ($name === null) {
            return null;
        }
        $wired = DeliveryModeNames::of($this->deliveryModes->servedDeliveryModes());
        if (! in_array($name, $wired, true)) {
            throw new InvalidClientMetadataException(
                'backchannel_token_delivery_mode',
                $metadata->sourceOf('backchannel_token_delivery_mode'),
                sprintf(
                    'The client "%s" registers the backchannel token delivery mode "%s", which this provider is not wired with; it serves %s.',
                    $clientId,
                    $name,
                    $wired === [] ? 'none' : implode(', ', $wired),
                ),
            );
        }

        return $this->deliveryModes->named($name);
    }

    /**
     * RFC 8707 §2
     *
     * @throws UnreadableClientMetadataException
     *
     * @return list<ResourceIndicator>
     */
    private function resources(string $clientId, ClientMetadata $metadata): array
    {
        $resources = [];
        foreach ($this->stringList($clientId, 'resources', $metadata) as $value) {
            try {
                $resources[] = new ResourceIndicator($value);
            } catch (InvalidArgumentException $exception) {
                throw self::keeping($exception, 'resources', $metadata->sourceOf('resources'));
            }
        }

        return $resources;
    }

    /**
     * RFC 6749 §3.1.2, RP-Initiated Logout §2, RFC 7591 §3.2.2
     *
     * @throws UnreadableClientMetadataException
     *
     * @return list<RedirectUri>
     */
    private function redirectUris(string $clientId, string $option, ClientMetadata $metadata): array
    {
        $uris = [];
        foreach ($this->stringList($clientId, $option, $metadata) as $value) {
            try {
                $uris[] = new RedirectUri($value);
            } catch (InvalidArgumentException $exception) {
                throw new InvalidRedirectUriException($option, $metadata->sourceOf($option), $exception->getMessage(), $exception);
            }
        }

        return $uris;
    }

    /**
     * @throws UnreadableClientMetadataException
     *
     * @return list<RequestUri>
     */
    private function requestUris(string $clientId, ClientMetadata $metadata): array
    {
        $uris = [];
        foreach ($this->stringList($clientId, 'request_uris', $metadata) as $value) {
            try {
                $uris[] = new RequestUri($value);
            } catch (InvalidArgumentException $exception) {
                throw self::keeping($exception, 'request_uris', $metadata->sourceOf('request_uris'));
            }
        }

        return $uris;
    }

    /**
     * @throws UnreadableClientMetadataException
     */
    private function clientUri(string $clientId, string $option, ClientMetadata $metadata): ?ClientUri
    {
        $uri = $this->text($clientId, $option, $metadata);

        return $uri === null ? null : self::uri($uri, $option, $metadata->sourceOf($option));
    }

    /**
     * @throws UnreadableClientMetadataException
     */
    private function initiateLoginUri(string $clientId, ClientMetadata $metadata): ?InitiateLoginUri
    {
        $value = $this->text($clientId, 'initiate_login_uri', $metadata);
        if ($value === null) {
            return null;
        }
        try {
            return new InitiateLoginUri($value);
        } catch (InvalidArgumentException $exception) {
            throw self::keeping($exception, 'initiate_login_uri', $metadata->sourceOf('initiate_login_uri'));
        }
    }

    /**
     * @throws UnreadableClientMetadataException
     */
    private static function uri(string $value, string $option, string $source): ClientUri
    {
        try {
            return new ClientUri($value);
        } catch (InvalidArgumentException $exception) {
            throw self::keeping($exception, $option, $source);
        }
    }

    /**
     * OIDC Registration §2, RFC 7591 §2
     *
     * The provider writes these into its own sentences, its pages and its console: nothing in them breaks, reorders or
     * hides a part of the line they are shown on.
     *
     * @throws InvalidClientMetadataException
     */
    private function plainText(string $clientId, string $option, ClientMetadata $metadata, int $maxLength): ?string
    {
        $value = $this->text($clientId, $option, $metadata);
        if ($value !== null && ! PlainText::holds($value, $maxLength)) {
            throw new InvalidClientMetadataException(
                $option,
                $metadata->sourceOf($option),
                sprintf(
                    'The %s option of the client "%s" must be plain text of at most %d characters, with no control, format or line separator character.',
                    $option,
                    $clientId,
                    $maxLength,
                ),
            );
        }

        return $value;
    }

    /**
     * RFC 7591 §2
     *
     * @throws InvalidClientMetadataException
     *
     * @return list<string>
     */
    private function contacts(string $clientId, ClientMetadata $metadata): array
    {
        $contacts = $this->stringList($clientId, 'contacts', $metadata);
        foreach ($contacts as $contact) {
            if (! PlainText::holds($contact, PlainText::MAX_LENGTH)) {
                throw new InvalidClientMetadataException(
                    'contacts',
                    $metadata->sourceOf('contacts'),
                    sprintf(
                        'The contacts option of the client "%s" must list plain texts of at most %d characters, with no control, format or line separator character.',
                        $clientId,
                        PlainText::MAX_LENGTH,
                    ),
                );
            }
        }

        return $contacts;
    }

    private function text(string $clientId, string $option, ClientMetadata $metadata): ?string
    {
        if (! $metadata->has($option)) {
            return null;
        }
        $value = $metadata->value($option);
        if (! is_string($value)) {
            throw new InvalidClientMetadataException(
                $option,
                $metadata->sourceOf($option),
                sprintf('The %s option of the client "%s" must be a string.', $option, $clientId),
            );
        }

        return $value;
    }

    /**
     * RFC 9396 §11
     *
     * @throws UnreadableClientMetadataException
     *
     * @return list<string>
     */
    private function authorizationDetailsTypes(string $clientId, ClientMetadata $metadata): array
    {
        $served = $this->authorizationDetailTypes->servedAuthorizationDetailTypes();
        $registered = $this->stringList($clientId, 'authorization_details_types', $metadata);
        foreach ($registered as $name) {
            if (! in_array($name, $served, true)) {
                throw $this->oneOf(
                    $clientId,
                    'authorization_details_types',
                    $metadata,
                    $served === [] ? ['none: this provider is wired with no authorization detail type'] : $served,
                );
            }
        }

        return $registered;
    }

    /**
     * @param list<string> $wired
     */
    private function oneOf(
        string $clientId,
        string $option,
        ClientMetadata $metadata,
        array $wired,
        ?UnsupportedAlgorithmException $previous = null,
    ): InvalidClientMetadataException {
        return new InvalidClientMetadataException(
            $option,
            $metadata->sourceOf($option),
            sprintf('The %s option of the client "%s" must be one of: %s.', $option, $clientId, implode(', ', $wired)),
            $previous,
        );
    }

    /**
     * RFC 8705 §3.4
     *
     * The tokens of a client that authenticates with mutual TLS are bound to its certificate whatever it registered, which
     * is answered in place of a false it sent (RFC 7591 §3.2.1).
     *
     * @throws UnreadableClientMetadataException
     */
    private function certificateBoundTokens(
        string $clientId,
        ClientMetadata $metadata,
        ClientAuthenticationMethodInterface $method,
        ProvisionedMembers $provisioned,
    ): bool {
        $option = 'tls_client_certificate_bound_access_tokens';
        $bound = $this->flag($clientId, $option, $metadata);
        if (! $bound && $method instanceof CertificateBindingMethodInterface) {
            $provisioned->record($option, true);
        }
        if ($bound && ! CertificateBinding::servedBy($this->methods->clientAuthenticationMethods())) {
            throw new InvalidClientMetadataException(
                $option,
                $metadata->sourceOf($option),
                sprintf(
                    'The client "%s" registers %s, and no client authentication method of this provider reads the certificate of a connection to bind a token to (RFC 8705 section 3).',
                    $clientId,
                    $option,
                ),
            );
        }

        return $bound;
    }

    /**
     * @throws UnreadableClientMetadataException
     */
    private function flag(string $clientId, string $key, ClientMetadata $metadata, bool $default = false): bool
    {
        if (! $metadata->has($key)) {
            return $default;
        }
        $value = $metadata->value($key);
        if (! is_bool($value)) {
            throw new InvalidClientMetadataException(
                $key,
                $metadata->sourceOf($key),
                sprintf('The %s option of the client "%s" must be a boolean.', $key, $clientId),
            );
        }

        return $value;
    }

    /**
     * @throws UnreadableClientMetadataException
     *
     * @return list<string>
     */
    private function stringList(string $clientId, string $key, ClientMetadata $metadata): array
    {
        if (! $metadata->has($key)) {
            return [];
        }
        $value = $metadata->value($key);
        $refusal = new InvalidClientMetadataException(
            $key,
            $metadata->sourceOf($key),
            sprintf('The %s option of the client "%s" must be a list of strings.', $key, $clientId),
        );
        if (! is_array($value)) {
            throw $refusal;
        }
        if (count($value) > self::MOST_VALUES) {
            throw new InvalidClientMetadataException(
                $key,
                $metadata->sourceOf($key),
                sprintf('The %s option of the client "%s" lists %d values at most.', $key, $clientId, self::MOST_VALUES),
            );
        }
        $list = [];
        foreach ($value as $item) {
            if (! is_string($item)) {
                throw $refusal;
            }
            $list[] = $item;
        }

        return $list;
    }

    private static function keeping(
        InvalidArgumentException $previous,
        ?string $member = null,
        ?string $source = null,
    ): InvalidClientMetadataException {
        return new InvalidClientMetadataException($member, $source, $previous->getMessage(), $previous);
    }
}
