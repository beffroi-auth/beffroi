<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Application\Client\Registration;

use Beffroi\Core\Tests\Fixture\FakePasswordHasher;
use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Core\Tests\Fixture\RecordingLogger;
use Beffroi\Oidc\Application\Client\Registration\KeptRegistration;
use Beffroi\Oidc\Domain\Client\ClientSecretInterface;
use Beffroi\Oidc\Domain\Client\Metadata\AttestedMembers;
use Beffroi\Oidc\Domain\Client\Metadata\DeclaredMembers;
use Beffroi\Oidc\Domain\Client\Metadata\ClientMetadataSourceInterface;
use Beffroi\Oidc\Domain\Client\Metadata\GrantedMembers;
use Beffroi\Oidc\Domain\Client\Registration\ClientRegistrationPolicy;
use Beffroi\Oidc\Domain\Scope\Scopes;
use Beffroi\Oidc\Domain\Client\HashedClientSecret;
use Beffroi\Oidc\Domain\Client\SharedClientSecret;
use Beffroi\Oidc\Domain\Client\ClientUri;
use Beffroi\Oidc\Exception\InvalidClientMetadataException;
use Beffroi\Oidc\Exception\SectorIdentifierUnavailableException;
use Beffroi\Oidc\Port\SectorIdentifierDocumentFetcherInterface;
use Beffroi\Oidc\Tests\Fixture\FakeSectorIdentifierDocumentFetcher;
use Beffroi\Oidc\Tests\Fixture\Grants;
use Beffroi\Oidc\Port\ServedGrantsInterface;
use Beffroi\Oidc\Tests\Fixture\Registrations;
use Beffroi\Oidc\Tests\Fixture\Subjects;
use function array_map;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;

/**
 * RFC 7591 §3.2.1
 */
final class RegistrationUnderThePolicyTest extends TestCase
{
    private const string SECRET = 'a-secret-the-provider-handed-it-of-at-least-32-characters';

    private const string REDIRECT_URI = 'https://rp.example/cb';

    private const string SECTOR_IDENTIFIER_URI = 'https://sector.example/redirect_uris.json';

    /**
     * RFC 8252 §7.1
     */
    private const string PRIVATE_USE = 'com.example.app:/oauth2redirect/example-provider';

    private const string JWKS_URI = 'https://terminal.example/jwks.json';

    private const string BACKCHANNEL_GRANT = 'urn:openid:params:grant-type:ciba';

    private const string NOT_UNDERSTOOD = 'a_member_of_a_later_specification';

    #[Test]
    public function aClientWhoseMethodProvesNoSecretIsHandedNone(): void
    {
        // When
        $kept = $this->read([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'none',
        ]);

        // Then
        static::assertNull($kept->secret);
        static::assertNull($kept->drawnSecret);
    }

    #[Test]
    public function aClientWhoseMethodProvesASecretAndHoldsNoneIsHandedOne(): void
    {
        // When
        $kept = $this->read([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertIsString($kept->drawnSecret);
        static::assertInstanceOf(HashedClientSecret::class, $kept->secret);
    }

    /**
     * RFC 7592 §2.2
     */
    #[Test]
    public function aClientThatAlreadyHoldsTheSecretItsMethodProvesKeepsIt(): void
    {
        // Given
        $held = new HashedClientSecret(new FakePasswordHasher()->hash(self::SECRET));

        // When
        $kept = $this->read([
            'redirect_uris' => ['https://rp.example/cb'],
        ], $held);

        // Then
        static::assertSame($held, $kept->secret);
        static::assertNull($kept->drawnSecret);
    }

    #[Test]
    public function aClientThatHoldsASecretOfAnotherShapeIsHandedOneItsMethodCanUse(): void
    {
        // Given
        $held = new HashedClientSecret(new FakePasswordHasher()->hash(self::SECRET));

        // When
        $kept = $this->read([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_jwt',
        ], $held);

        // Then
        static::assertIsString($kept->drawnSecret);
        static::assertInstanceOf(SharedClientSecret::class, $kept->secret);
    }

    /**
     * RFC 7591 §3.1.1, RFC 7592 §2.2
     */
    #[Test]
    public function whatAnAuthorisationPutInFrontOfTheMembersIsKeptApart(): void
    {
        // When
        $kept = $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'client_name' => 'What the client typed',
            ],
            inFront: [
                new AttestedMembers([
                    'client_name' => 'Invoice reader, attested',
                ]),
            ],
        );

        // Then
        static::assertSame(
            [
                'client_name' => 'Invoice reader, attested',
            ],
            $kept->attested,
        );
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    #[DataProvider('provideRequirementsOfAuthTime')]
    public function whetherAClientRequiresAuthTimeIsKeptAsItRegisteredIt(bool $required): void
    {
        // When
        $kept = $this->read([
            'redirect_uris' => [self::REDIRECT_URI],
            'require_auth_time' => $required,
        ]);

        // Then
        static::assertSame($required, $kept->metadata['require_auth_time']);
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function provideRequirementsOfAuthTime(): iterable
    {
        yield 'required' => [true];
        yield 'not required' => [false];
    }

    /**
     * RFC 7591 §5
     */
    #[Test]
    public function aPageTheClientRegistersOffTheHostsOfItsRedirectUrisIsLeftOut(): void
    {
        // When
        $kept = $this->read([
            'redirect_uris' => [self::REDIRECT_URI],
            'logo_uri' => 'https://cdn.example/logo.png',
            'policy_uri' => 'https://rp.example/policy',
        ]);

        // Then
        static::assertSame(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'policy_uri' => 'https://rp.example/policy',
            ],
            $kept->metadata,
        );
    }

    /**
     * RFC 7591 §2.2, §5
     */
    #[Test]
    public function aPageInALanguageTheClientRegistersOffTheHostsOfItsRedirectUrisIsLeftOut(): void
    {
        // When
        $kept = $this->read([
            'redirect_uris' => [self::REDIRECT_URI],
            'logo_uri#fr' => 'https://cdn.example/logo-fr.png',
            'policy_uri#fr' => 'https://rp.example/politique',
        ]);

        // Then
        static::assertSame(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'policy_uri#fr' => 'https://rp.example/politique',
            ],
            $kept->metadata,
        );
    }

    /**
     * RFC 7591 §5
     */
    #[Test]
    public function thePagesLeftOutAreNamedInTheLog(): void
    {
        // Given
        $logger = new RecordingLogger();

        // When
        $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'client_uri' => 'https://elsewhere.example/',
                'tos_uri' => 'https://elsewhere.example/tos',
            ],
            logger: $logger,
        );

        // Then
        static::assertSame(
            [
                [
                    'level' => LogLevel::NOTICE,
                    'message' => 'The client "{client_id}" registered pages off the hosts of its redirect URIs, left out of its registration (RFC 7591 section 5): {members}',
                    'context' => [
                        'client_id' => 'drawn-identifier',
                        'members' => '"client_uri", "tos_uri"',
                    ],
                ],
            ],
            $logger->records,
        );
    }

    /**
     * RFC 7591 §2.2, §5
     */
    #[Test]
    public function thePagesInALanguageLeftOutAreNamedInTheLog(): void
    {
        // Given
        $logger = new RecordingLogger();

        // When
        $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'tos_uri#de' => 'https://elsewhere.example/agb',
            ],
            logger: $logger,
        );

        // Then
        static::assertSame('"tos_uri#de"', $logger->records[0]['context']['members'] ?? null);
    }

    /**
     * RFC 7591 §2.3, §3.1.1, §5
     */
    #[Test]
    public function aPageAnAuthorityAttestsOverOneTheClientSentOffTheHostsIsKept(): void
    {
        // When
        $kept = $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'logo_uri' => 'https://elsewhere.example/logo.png',
            ],
            inFront: [
                new AttestedMembers([
                    'logo_uri' => 'https://cdn.example/logo.png',
                ]),
            ],
        );

        // Then
        static::assertSame('https://cdn.example/logo.png', $kept->metadata['logo_uri'] ?? null);
    }

    /**
     * RFC 7591 §2.3, §5
     */
    #[Test]
    public function aPageAnAuthorityAttestsOffTheHostsIsKept(): void
    {
        // When
        $kept = $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
            ],
            inFront: [
                new AttestedMembers([
                    'logo_uri' => 'https://cdn.example/logo.png',
                ]),
            ],
        );

        // Then
        static::assertSame('https://cdn.example/logo.png', $kept->metadata['logo_uri'] ?? null);
    }

    /**
     * RFC 7591 §3.2.1
     */
    #[Test]
    public function whatTheProviderProvisionedIsKeptApartFromWhatTheClientSent(): void
    {
        // When
        $kept = $this->read([
            'redirect_uris' => [self::REDIRECT_URI],
        ]);

        // Then
        static::assertSame('drawn-identifier', $kept->provisioned['client_name'] ?? null);
        static::assertArrayNotHasKey('client_name', $kept->metadata);
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function aMemberThisProviderDoesNotUnderstandIsLeftOutOfWhatTheClientSent(): void
    {
        // When
        $kept = $this->read([
            'redirect_uris' => [self::REDIRECT_URI],
            self::NOT_UNDERSTOOD => 'anything',
        ]);

        // Then
        static::assertSame(
            [
                'redirect_uris' => [self::REDIRECT_URI],
            ],
            $kept->metadata,
        );
    }

    /**
     * RFC 7591 §2, §2.3
     */
    #[Test]
    public function aMemberThisProviderDoesNotUnderstandIsLeftOutOfWhatAStatementSigned(): void
    {
        // When
        $kept = $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
            ],
            inFront: [
                new AttestedMembers([
                    'client_name' => 'Invoice reader, attested',
                    self::NOT_UNDERSTOOD => 'anything',
                ]),
            ],
        );

        // Then
        static::assertSame(
            [
                'client_name' => 'Invoice reader, attested',
            ],
            $kept->attested,
        );
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function theMembersThisProviderDoesNotUnderstandAreNamedInTheLog(): void
    {
        // Given
        $logger = new RecordingLogger();

        // When
        $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                self::NOT_UNDERSTOOD => 'anything',
            ],
            inFront: [
                new AttestedMembers([
                    'software_roles' => ['payments'],
                ]),
            ],
            logger: $logger,
        );

        // Then
        static::assertSame(
            [
                [
                    'level' => LogLevel::NOTICE,
                    'message' => 'The client "{client_id}" sent members this provider does not understand, left out of its registration (RFC 7591 section 2): {members}',
                    'context' => [
                        'client_id' => 'drawn-identifier',
                        'members' => '"software_roles", "' . self::NOT_UNDERSTOOD . '"',
                    ],
                ],
            ],
            $logger->records,
        );
    }

    /**
     * RFC 7591 §2, §2.2, §3.2.1, Decision 0009
     */
    #[Test]
    public function aVariantTheClientSendsOfAMemberAStatementSignedIsLeftOutOfWhatItSent(): void
    {
        // When
        $kept = $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'client_name#de' => 'Acme Haushalt',
            ],
            inFront: [
                new AttestedMembers([
                    'client_name' => 'Acme Budget',
                ]),
            ],
        );

        // Then
        static::assertArrayNotHasKey('client_name#de', $kept->metadata);
    }

    /**
     * RFC 7591 §2, §3.2.1, Decision 0009
     */
    #[Test]
    public function theVariantsTheClientSendsOfAMemberAStatementSignedAreNamedInTheLog(): void
    {
        // Given
        $logger = new RecordingLogger();

        // When
        $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'client_name#de' => 'Acme Haushalt',
            ],
            inFront: [
                new AttestedMembers([
                    'client_name' => 'Acme Budget',
                ]),
            ],
            logger: $logger,
        );

        // Then
        static::assertSame(
            [
                [
                    'level' => LogLevel::NOTICE,
                    'message' => 'The client "{client_id}" sent its own variants of members an authority signed for it, left out of its registration (decision 0009, RFC 7591 sections 2 and 3.2.1): {members}',
                    'context' => [
                        'client_id' => 'drawn-identifier',
                        'members' => '"client_name#de"',
                    ],
                ],
            ],
            $logger->records,
        );
    }

    /**
     * RFC 7591 §2, §3.2.2
     */
    #[Test]
    public function aRefusedRegistrationLogsNothingOfWhatItLeftOut(): void
    {
        // Given
        $logger = new RecordingLogger();

        // When
        try {
            $this->read(
                [
                    'redirect_uris' => [self::REDIRECT_URI],
                    'scope' => 'openid a-scope-the-tenant-does-not-offer',
                    self::NOT_UNDERSTOOD => 'anything',
                ],
                logger: $logger,
            );
        } catch (InvalidClientMetadataException) {
        }

        // Then
        static::assertSame([], $logger->records);
    }

    /**
     * RFC 7591 §3.2.2, §5
     */
    #[Test]
    public function aRefusedRegistrationLogsNothingOfThePagesItLeftOut(): void
    {
        // Given
        $logger = new RecordingLogger();

        // When
        try {
            $this->read(
                [
                    'redirect_uris' => [self::REDIRECT_URI],
                    'scope' => 'openid a-scope-the-tenant-does-not-offer',
                    'logo_uri' => 'https://cdn.example/logo.png',
                ],
                logger: $logger,
            );
        } catch (InvalidClientMetadataException) {
        }

        // Then
        static::assertSame([], $logger->records);
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function aRegistrationThisProviderUnderstandsWhollyLogsNothing(): void
    {
        // Given
        $logger = new RecordingLogger();

        // When
        $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
            ],
            logger: $logger,
        );

        // Then
        static::assertSame([], $logger->records);
    }

    /**
     * RFC 7591 §3.1.1
     */
    #[Test]
    public function aStatementNoModeReadIsNotKept(): void
    {
        // When
        $kept = $this->read([
            'redirect_uris' => [self::REDIRECT_URI],
            'software_statement' => 'a-statement-nobody-verified',
        ]);

        // Then
        static::assertSame(
            [
                'redirect_uris' => [self::REDIRECT_URI],
            ],
            $kept->metadata,
        );
    }

    /**
     * RFC 7591 §3.2.1
     */
    #[Test]
    public function theStatementAModeReadWinsOverAnotherTheRequestCarries(): void
    {
        // When
        $kept = $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'software_statement' => 'another-statement',
            ],
            inFront: [
                new AttestedMembers([
                    'client_name' => 'Invoice reader, attested',
                ]),
            ],
            statement: 'the-statement-the-mode-read',
        );

        // Then
        static::assertSame('the-statement-the-mode-read', $kept->metadata['software_statement'] ?? null);
    }

    /**
     * RFC 7591 §3.2.1
     */
    #[Test]
    public function theStatementAModeReadWinsOverOneASourceInFrontCarries(): void
    {
        // When
        $kept = $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
            ],
            inFront: [
                new DeclaredMembers([
                    'software_statement' => 'a-statement-a-source-carries',
                ]),
            ],
            statement: 'the-statement-the-mode-read',
        );

        // Then
        static::assertSame('the-statement-the-mode-read', $kept->metadata['software_statement'] ?? null);
    }

    /**
     * RFC 7591 §3.1.1
     */
    #[Test]
    public function aStatementNobodyReadIsNamedInTheLog(): void
    {
        // Given
        $logger = new RecordingLogger();

        // When
        $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'software_statement' => 'a-statement-nobody-verified',
            ],
            logger: $logger,
        );

        // Then
        static::assertSame(
            [
                [
                    'level' => LogLevel::NOTICE,
                    'message' => 'The client "{client_id}" sent a software_statement nobody read, left out of its registration (RFC 7591 section 3.1.1).',
                    'context' => [
                        'client_id' => 'drawn-identifier',
                    ],
                ],
            ],
            $logger->records,
        );
    }

    /**
     * RFC 7591 §3.1.1
     */
    #[Test]
    #[DataProvider('provideStatementsNobodyRead')]
    public function aStatementNobodyReadIsNamedInTheLogWhateverItCarries(mixed $carried, ?string $read): void
    {
        // Given
        $logger = new RecordingLogger();

        // When
        $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'software_statement' => $carried,
            ],
            logger: $logger,
            statement: $read,
        );

        // Then
        static::assertSame(
            ['The client "{client_id}" sent a software_statement nobody read, left out of its registration (RFC 7591 section 3.1.1).'],
            array_map(static fn (array $record): string => $record['message'], $logger->records),
        );
    }

    /**
     * @return iterable<string, array{mixed, string|null}>
     */
    public static function provideStatementsNobodyRead(): iterable
    {
        yield 'an empty string' => ['', null];
        yield 'false' => [false, null];
        yield 'true beside the statement read' => [true, 'the-statement-the-mode-read'];
        yield 'another statement beside the one read' => ['another-statement', 'the-statement-the-mode-read'];
    }

    /**
     * RFC 7591 §3.2.1, RFC 7592 §2.2
     */
    #[Test]
    public function aRequestThatCarriesNoStatementBesideTheOneReadLogsNothing(): void
    {
        // Given
        $logger = new RecordingLogger();

        // When
        $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
            ],
            logger: $logger,
            statement: 'the-statement-the-mode-read',
        );

        // Then
        static::assertSame([], $logger->records);
    }

    /**
     * RFC 7591 §3.1.1, §3.2.2
     */
    #[Test]
    public function aRefusedRegistrationLogsNothingOfTheStatementNobodyRead(): void
    {
        // Given
        $logger = new RecordingLogger();

        // When
        try {
            $this->read(
                [
                    'redirect_uris' => [self::REDIRECT_URI],
                    'scope' => 'openid a-scope-the-tenant-does-not-offer',
                    'software_statement' => 'a-statement-nobody-verified',
                ],
                logger: $logger,
            );
        } catch (InvalidClientMetadataException) {
        }

        // Then
        static::assertSame([], $logger->records);
    }

    /**
     * RFC 7591 §3.2.1
     */
    #[Test]
    public function theStatementAModeReadIsNotNamedInTheLog(): void
    {
        // Given
        $logger = new RecordingLogger();

        // When
        $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'software_statement' => 'the-statement-the-mode-read',
            ],
            inFront: [
                new AttestedMembers([
                    'client_name' => 'Invoice reader, attested',
                ]),
            ],
            logger: $logger,
            statement: 'the-statement-the-mode-read',
        );

        // Then
        static::assertSame([], $logger->records);
    }

    /**
     * RFC 7592 §2.2, Decision 0043
     */
    #[Test]
    public function whatATokenGaveIsKeptOutOfWhatTheClientSent(): void
    {
        // When
        $kept = $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
            ],
            granted: new GrantedMembers([
                'resources' => ['https://api.example/invoices'],
            ]),
        );

        // Then
        static::assertSame(
            [
                'redirect_uris' => [self::REDIRECT_URI],
            ],
            $kept->metadata,
        );
    }

    /**
     * RFC 8693 §2.1, Decision 0043
     */
    #[Test]
    public function aClientATokenGaveTheExchangeToRegistersTheGrantThatExchanges(): void
    {
        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIs('The client "drawn-identifier" declares a token_exchange and no grant that would exchange anything: register one of: urn:ietf:params:oauth:grant-type:token-exchange.');

        // When
        $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
            ],
            grants: Grants::servedWithTokenExchange(),
            granted: new GrantedMembers([
                'token_exchange' => [
                    'subject_token_types' => ['urn:ietf:params:oauth:token-type:access_token'],
                ],
            ]),
        );
    }

    #[Test]
    public function aRegistrationNothingWasPutInFrontOfKeepsNothingApart(): void
    {
        // When
        $kept = $this->read([
            'redirect_uris' => [self::REDIRECT_URI],
        ]);

        // Then
        static::assertNull($kept->attested);
    }

    /**
     * Decision 0017
     */
    #[Test]
    public function aTenantWithoutAPolicyWritesNothingOnTheRegistration(): void
    {
        // When
        $kept = $this->read([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertSame([], $kept->assigned);
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function aRegistrationThatNamesNoScopeTakesWhatTheTenantWrote(): void
    {
        // When
        $kept = $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
            ],
            policy: new ClientRegistrationPolicy('a-mode', defaultScopes: Scopes::parse('openid offline_access')),
        );

        // Then
        static::assertSame(
            [
                'scope' => 'openid offline_access',
            ],
            $kept->assigned,
        );
    }

    #[Test]
    public function aRegistrationThatNamesItsOwnScopeKeepsIt(): void
    {
        // When
        $kept = $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'scope' => 'openid',
            ],
            policy: new ClientRegistrationPolicy('a-mode', defaultScopes: Scopes::parse('openid offline_access')),
        );

        // Then
        static::assertSame([], $kept->assigned);
        static::assertSame('openid', $kept->metadata['scope']);
    }

    /**
     * Decision 0009
     */
    #[Test]
    public function aDefaultSetOfScopesTheTenantDoesNotOfferIsRefused(): void
    {
        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('registers the scope "invoices.read", which this tenant does not hand out tokens for');

        // When
        $this->read(
            [
                'redirect_uris' => [self::REDIRECT_URI],
            ],
            policy: new ClientRegistrationPolicy('a-mode', defaultScopes: Scopes::parse('openid invoices.read')),
        );
    }

    /**
     * OIDC Registration §5
     *
     * @param list<string> $document
     */
    #[Test]
    #[DataProvider('provideSectorsThatDoNotHold')]
    public function aSectorTheClientCannotBackIsRefused(
        string $sectorIdentifierUri,
        ?string $unreadable,
        array $document,
        string $named,
    ): void {
        // Given
        $documents = new FakeSectorIdentifierDocumentFetcher($document);
        $documents->failure = $unreadable === null ? null : new SectorIdentifierUnavailableException($unreadable);

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains($named);

        // When
        $this->read([
            'redirect_uris' => [self::REDIRECT_URI],
            'token_endpoint_auth_method' => 'none',
            'subject_type' => 'pairwise',
            'sector_identifier_uri' => $sectorIdentifierUri,
        ], documents: $documents);
    }

    /**
     * @return iterable<string, array{string, string|null, list<string>, string}>
     */
    public static function provideSectorsThatDoNotHold(): iterable
    {
        yield 'a document served in plain HTTP' => [
            'http://sector.example/redirect_uris.json',
            null,
            [self::REDIRECT_URI],
            'must use HTTPS',
        ];

        yield 'a document that redirects' => [
            self::SECTOR_IDENTIFIER_URI,
            'https://sector.example/redirect_uris.json redirects, and no outbound request follows a redirect; publish the document at the URL that is registered.',
            [],
            'cannot be read as the JSON array of redirection URIs of OIDC Registration section 5',
        ];

        yield 'a document that is no JSON array' => [
            self::SECTOR_IDENTIFIER_URI,
            'https://sector.example/redirect_uris.json does not answer the JSON array of redirection URIs of OIDC Registration section 5.',
            [],
            'cannot be read as the JSON array of redirection URIs of OIDC Registration section 5',
        ];

        yield 'a document that omits a redirection URI the client registers' => [
            self::SECTOR_IDENTIFIER_URI,
            null,
            ['https://somebody-else.example/cb'],
            'does not list the URI "' . self::REDIRECT_URI . '"',
        ];
    }

    /**
     * CIBA Core §4, OIDC Registration §5
     */
    #[Test]
    public function aBackchannelClientPublishesItsKeysInTheDocumentOfItsSector(): void
    {
        // Given
        $documents = new FakeSectorIdentifierDocumentFetcher([self::JWKS_URI, 'https://another-terminal.example/jwks.json']);

        // When
        $kept = $this->read(self::backchannelClaimingASector(), documents: $documents, grants: Grants::servedWithCiba());

        // Then
        static::assertSame([self::SECTOR_IDENTIFIER_URI], array_map(
            static fn (ClientUri $read): string => $read->value,
            $documents->fetched,
        ));
        static::assertSame(self::JWKS_URI, $kept->metadata['jwks_uri']);
    }

    #[Test]
    public function aBackchannelClientWhoseKeysTheDocumentOmitsIsRefused(): void
    {
        // Given
        $documents = new FakeSectorIdentifierDocumentFetcher(['https://another-terminal.example/jwks.json']);

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('does not list the URI "' . self::JWKS_URI . '"');

        // When
        $this->read(self::backchannelClaimingASector(), documents: $documents, grants: Grants::servedWithCiba());
    }

    /**
     * CIBA Core §4
     */
    #[Test]
    public function aBackchannelClientThatSaysItsSectorNoWayIsRefused(): void
    {
        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('CIBA Core section 4');

        // When
        $this->read([
            'grant_types' => [self::BACKCHANNEL_GRANT],
            'backchannel_token_delivery_mode' => 'poll',
            'token_endpoint_auth_method' => 'client_secret_basic',
            'subject_type' => 'pairwise',
        ], grants: Grants::servedWithCiba());
    }

    /**
     * @return array<string, mixed>
     */
    private static function backchannelClaimingASector(): array
    {
        return [
            'grant_types' => [self::BACKCHANNEL_GRANT],
            'backchannel_token_delivery_mode' => 'poll',
            'token_endpoint_auth_method' => 'private_key_jwt',
            'subject_type' => 'pairwise',
            'jwks_uri' => self::JWKS_URI,
            'sector_identifier_uri' => self::SECTOR_IDENTIFIER_URI,
        ];
    }

    /**
     * CIBA Core §4
     */
    #[Test]
    public function aBackchannelClientThatAuthenticatesWithASecretCannotClaimTheSectorOfItsKeys(): void
    {
        // Given
        $documents = new FakeSectorIdentifierDocumentFetcher([self::JWKS_URI]);

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('can vouch for no URI of the client');

        // When
        $this->read(self::backchannelWithASecretClaimingASector(), documents: $documents, grants: Grants::servedWithCiba());
    }

    /**
     * OIDC Registration §5
     */
    #[Test]
    public function aDocumentThatCanVouchForNoUriOfTheClientIsNeverRead(): void
    {
        // Given
        $documents = new FakeSectorIdentifierDocumentFetcher([self::JWKS_URI]);

        // When
        try {
            $this->read(self::backchannelWithASecretClaimingASector(), documents: $documents, grants: Grants::servedWithCiba());
        } catch (InvalidClientMetadataException) {
        }

        // Then
        static::assertSame([], $documents->fetched);
    }

    /**
     * @return array<string, mixed>
     */
    private static function backchannelWithASecretClaimingASector(): array
    {
        return [
            ...self::backchannelClaimingASector(),
            'token_endpoint_auth_method' => 'client_secret_basic',
        ];
    }

    /**
     * OIDC Core §8.1, RFC 8628 §3.4
     */
    #[Test]
    public function aClientTheDeviceGrantReachesCannotClaimTheSectorOfItsRedirection(): void
    {
        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('registers nothing that says which sector');

        // When
        $this->read([
            'redirect_uris' => [self::REDIRECT_URI],
            'grant_types' => ['authorization_code', 'urn:ietf:params:oauth:grant-type:device_code'],
            'token_endpoint_auth_method' => 'client_secret_basic',
            'subject_type' => 'pairwise',
        ], grants: Grants::servedWithDeviceCode());
    }

    /**
     * OIDC Core §8.1, RFC 8252 §7.1
     */
    #[Test]
    public function aPairwiseClientSentBackToAPrivateUseSchemeWithoutADocumentIsRefused(): void
    {
        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('a redirection URI that names no host (RFC 8252 section 7.1), so it registers a sector_identifier_uri');

        // When
        $this->read([
            'redirect_uris' => [self::PRIVATE_USE],
            'token_endpoint_auth_method' => 'none',
            'subject_type' => 'pairwise',
        ]);
    }

    /**
     * OIDC Registration §5, RFC 8252 §7.1
     */
    #[Test]
    public function aPairwiseClientSentBackToAPrivateUseSchemeRegistersTheSectorItsDocumentBacks(): void
    {
        // Given
        $documents = new FakeSectorIdentifierDocumentFetcher([self::PRIVATE_USE]);

        // When
        $this->read([
            'redirect_uris' => [self::PRIVATE_USE],
            'token_endpoint_auth_method' => 'none',
            'subject_type' => 'pairwise',
            'sector_identifier_uri' => self::SECTOR_IDENTIFIER_URI,
        ], documents: $documents);

        // Then
        static::assertSame([self::SECTOR_IDENTIFIER_URI], array_map(
            static fn (ClientUri $read): string => $read->value,
            $documents->fetched,
        ));
    }

    #[Test]
    public function aSectorTheDocumentBacksIsRegistered(): void
    {
        // Given
        $documents = new FakeSectorIdentifierDocumentFetcher([self::REDIRECT_URI, 'https://another-client.example/cb']);

        // When
        $kept = $this->read([
            'redirect_uris' => [self::REDIRECT_URI],
            'token_endpoint_auth_method' => 'none',
            'subject_type' => 'pairwise',
            'sector_identifier_uri' => self::SECTOR_IDENTIFIER_URI,
        ], documents: $documents);

        // Then
        static::assertSame([self::SECTOR_IDENTIFIER_URI], array_map(
            static fn (ClientUri $read): string => $read->value,
            $documents->fetched,
        ));
        static::assertNull($kept->secret);
    }

    #[Test]
    public function aClientThatClaimsNoSectorHasNothingRead(): void
    {
        // Given
        $documents = new FakeSectorIdentifierDocumentFetcher();

        // When
        $this->read([
            'redirect_uris' => [self::REDIRECT_URI],
            'token_endpoint_auth_method' => 'none',
            'subject_type' => 'pairwise',
        ], documents: $documents);

        // Then
        static::assertSame([], $documents->fetched);
    }

    /**
     * @param array<string, mixed> $members
     * @param list<ClientMetadataSourceInterface> $inFront
     */
    private function read(
        array $members,
        ?ClientSecretInterface $held = null,
        ?SectorIdentifierDocumentFetcherInterface $documents = null,
        ?ServedGrantsInterface $grants = null,
        ?ClientRegistrationPolicy $policy = null,
        array $inFront = [],
        ?GrantedMembers $granted = null,
        ?LoggerInterface $logger = null,
        ?string $statement = null,
    ): KeptRegistration {
        return Registrations::underThePolicy(
            Registrations::reader(grants: $grants, subjects: Subjects::bothKinds()),
            documents: $documents,
            logger: $logger,
        )->read(Fixtures::tenant(), 'drawn-identifier', $inFront, $members, $policy, $held, $granted, statement: $statement);
    }
}
