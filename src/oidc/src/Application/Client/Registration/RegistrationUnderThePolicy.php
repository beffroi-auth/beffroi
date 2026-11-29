<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Client\Registration;

use function array_map;
use function array_reverse;
use function implode;
use function sprintf;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Port\PasswordHasherInterface;
use Beffroi\Oidc\Application\Client\ClientMetadataReader;
use Beffroi\Oidc\Application\Client\Method\SecretKeepingMethodInterface;
use Beffroi\Oidc\Application\Secret\SecretDrawer;
use Beffroi\Oidc\Domain\Client\ClientAuthenticationMethodInterface;
use Beffroi\Oidc\Domain\Client\ClientSecretInterface;
use Beffroi\Oidc\Domain\Client\Metadata\AssignedMembers;
use Beffroi\Oidc\Domain\Client\Metadata\ClientMetadata;
use Beffroi\Oidc\Domain\Client\Metadata\ClientMetadataSourceInterface;
use Beffroi\Oidc\Domain\Client\Metadata\GrantedMembers;
use Beffroi\Oidc\Domain\Client\Metadata\RegisteredMembers;
use Beffroi\Oidc\Domain\Client\Metadata\SentMembersInterface;
use Beffroi\Oidc\Domain\Client\Metadata\SpecifiedDefaults;
use Beffroi\Oidc\Domain\Client\Registration\ClientRegistrationPolicy;
use Beffroi\Oidc\Exception\InvalidClientMetadataException;
use Beffroi\Oidc\Exception\UnreadableClientMetadataException;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * RFC 7591 §2, §3.1, RFC 7592 §2.2
 *
 * A creation and a replacement both go through this alone, so an update reaches nothing a registration could not.
 */
final readonly class RegistrationUnderThePolicy
{
    private const string METHOD = 'token_endpoint_auth_method';

    public function __construct(
        private ClientMetadataReader $reader,
        private RegistrationHeldToTheTenant $tenantOffer,
        private RegistrationSignedWithHeldKeys $tenantKeys,
        private RegistrationHeldToItsSector $sector,
        private SecretDrawer $secrets,
        private PasswordHasherInterface $hasher,
        private LoggerInterface $logger = new NullLogger(),
    ) {
    }

    /**
     * RFC 7591 §3.1.1
     *
     * @param list<ClientMetadataSourceInterface> $sources the one that wins first
     *
     * @return array<string, mixed>
     */
    private static function described(array $sources): array
    {
        $described = [];
        foreach (array_reverse($sources) as $source) {
            $described = [...$described, ...$source->members()];
        }

        return $described;
    }

    /**
     * RFC 7591 §3.1.1, §3.2.1
     *
     * A software statement is kept only as the one the registration was read with: a statement nobody read is ignored.
     *
     * @param list<ClientMetadataSourceInterface> $inFront
     * @param array<string, mixed> $members
     * @param string|null $statement the one the registration was read with
     *
     * @throws UnreadableClientMetadataException
     */
    public function read(
        Tenant $tenant,
        string $clientId,
        array $inFront,
        array $members,
        ?ClientRegistrationPolicy $policy,
        ?ClientSecretInterface $kept = null,
        ?GrantedMembers $granted = null,
        bool $administration = false,
        ?string $statement = null,
    ): KeptRegistration {
        $carried = $members[SoftwareStatementAuthorization::MEMBER] ?? null;
        unset($members[SoftwareStatementAuthorization::MEMBER]);
        $sent = [...$inFront, new RegisteredMembers($members)];
        $ignored = $this->reader->unknownIn(new ClientMetadata($sent));
        $overridden = $this->reader->overriddenIn(new ClientMetadata($sent));
        $leftOut = [...$ignored, ...$overridden];
        $inFront = self::without($inFront, $leftOut);
        $sent = self::without($sent, $leftOut);
        $unshown = $this->reader->unshownPagesIn($clientId, new ClientMetadata($sent));
        $sent = self::without($sent, $unshown);

        $registered = new ClientMetadata([...$sent, new SpecifiedDefaults()]);
        $method = $this->reader->authenticationMethodOf($clientId, $registered);
        if ($administration) {
            self::assertAuthenticatesWithAKey($clientId, $method, $registered);
        }
        $assigned = new AssignedMembers($policy?->membersWrittenOn($method, $registered) ?? []);
        $metadata = new ClientMetadata([...$sent, ...($granted === null ? [] : [$granted]), $assigned, new SpecifiedDefaults()]);

        $drawn = null;
        $secret = null;
        if ($method instanceof SecretKeepingMethodInterface) {
            $secret = $kept !== null && $method->accepts($kept) ? $kept : null;
            if ($secret === null) {
                $drawn = $this->secrets->draw();
                $secret = $method->keep($drawn, $this->hasher);
            }
        }

        $read = $this->reader->readWithWhatItProvisions($clientId, $metadata, $secret !== null);
        $registration = $read->registration;
        $this->tenantOffer->assertHolds($tenant, $registration, $metadata);
        $this->tenantKeys->assertHolds($tenant, $registration, $metadata);
        $this->sector->assertHolds($registration, $metadata);
        $this->leftOut(
            'The client "{client_id}" sent members this provider does not understand, left out of its registration (RFC 7591 section 2): {members}',
            $clientId,
            $ignored,
        );
        $this->leftOut(
            'The client "{client_id}" sent its own variants of members an authority signed for it, left out of its registration (decision 0009, RFC 7591 sections 2 and 3.2.1): {members}',
            $clientId,
            $overridden,
        );
        if ($carried !== null && $carried !== $statement) {
            $this->logger->notice('The client "{client_id}" sent a software_statement nobody read, left out of its registration (RFC 7591 section 3.1.1).', [
                'client_id' => $clientId,
            ]);
        }
        $this->leftOut(
            'The client "{client_id}" registered pages off the hosts of its redirect URIs, left out of its registration (RFC 7591 section 5): {members}',
            $clientId,
            $unshown,
        );
        $keptMetadata = self::described($sent);
        if ($statement !== null) {
            // Written last, so that no source in front answers another statement than the one the registration was read with.
            $keptMetadata[SoftwareStatementAuthorization::MEMBER] = $statement;
        }

        return new KeptRegistration(
            $keptMetadata,
            $assigned->members(),
            $inFront === [] ? null : self::described($inFront),
            $secret,
            $drawn,
            $read->provisioned,
        );
    }

    /**
     * A source of another kind keeps what it carries, and the reader refuses what it does not understand.
     *
     * @param list<ClientMetadataSourceInterface> $sources
     * @param list<string> $members
     *
     * @return ($sources is non-empty-list ? non-empty-list<ClientMetadataSourceInterface> : list<ClientMetadataSourceInterface>)
     */
    private static function without(array $sources, array $members): array
    {
        return array_map(
            static fn (ClientMetadataSourceInterface $source): ClientMetadataSourceInterface => $source instanceof SentMembersInterface
                ? $source->without($members)
                : $source,
            $sources,
        );
    }

    /**
     * @param list<string> $members
     */
    private function leftOut(string $message, string $clientId, array $members): void
    {
        if ($members === []) {
            return;
        }
        $this->logger->notice($message, [
            'client_id' => $clientId,
            'members' => implode(', ', array_map(static fn (string $member): string => '"' . $member . '"', $members)),
        ]);
    }

    /**
     * Decision 0038: a client of the administration API authenticates with a key, `private_key_jwt` or mTLS, and never
     * with a secret it shares with the provider, nor without authenticating at all.
     *
     * @throws InvalidClientMetadataException when its method keeps a secret or authenticates nothing
     */
    private static function assertAuthenticatesWithAKey(string $clientId, ClientAuthenticationMethodInterface $method, ClientMetadata $registered): void
    {
        if ($method->authenticatesClient() && ! $method instanceof SecretKeepingMethodInterface) {
            return;
        }

        throw new InvalidClientMetadataException(
            self::METHOD,
            $registered->has(self::METHOD) ? $registered->sourceOf(self::METHOD) : null,
            sprintf(
                'The client "%s" is registered for the administration of the tenant, whose clients authenticate with a key, private_key_jwt or mTLS, and never with a secret they share with the provider (decision 0038).',
                $clientId,
            ),
        );
    }
}
