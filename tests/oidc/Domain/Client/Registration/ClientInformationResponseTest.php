<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Domain\Client\Registration;

use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Domain\Client\ClientRecord;
use Beffroi\Oidc\Domain\Client\ClientSecretInterface;
use Beffroi\Oidc\Domain\Client\Registration\ClientInformationResponse;
use Beffroi\Oidc\Domain\Client\SharedClientSecret;
use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use Beffroi\Oidc\Tests\Fixture\Secrets;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Uid\Uuid;

/**
 * RFC 7591 §3.2.1, RFC 7592 §3
 */
final class ClientInformationResponseTest extends TestCase
{
    private const string URI = 'https://id.acme.example/register/drawn-identifier';

    #[Test]
    public function itAnswersTheIdentifierTheDateAndWhatWasRegistered(): void
    {
        // Given
        $response = new ClientInformationResponse(ClientInformationResponse::INFORMED, self::record(), self::URI);

        // When
        $parameters = $response->parameters();

        // Then
        static::assertSame(
            [
                'client_id' => 'drawn-identifier',
                'client_id_issued_at' => Fixtures::now()->getTimestamp(),
                'registration_client_uri' => self::URI,
                'redirect_uris' => ['https://rp.example/cb'],
            ],
            $parameters,
        );
    }

    /**
     * RFC 7591 §3.2.1
     */
    #[Test]
    public function aSecretIsAnsweredWithTheDateItDoesNotExpireOn(): void
    {
        // Given
        $response = new ClientInformationResponse(
            ClientInformationResponse::REGISTERED,
            self::record(new SharedClientSecret('a2b0c5d1e9f4a7b3c8d2e6f0a1b5c9d3')),
            self::URI,
            'the-drawn-value',
        );

        // When
        $parameters = $response->parameters();

        // Then
        static::assertSame('the-drawn-value', $parameters['client_secret']);
        static::assertSame(0, $parameters['client_secret_expires_at']);
    }

    #[Test]
    public function aClientWithoutASecretIsAnsweredNone(): void
    {
        // Given
        $response = new ClientInformationResponse(ClientInformationResponse::REGISTERED, self::record(), self::URI);

        // When
        $parameters = $response->parameters();

        // Then
        static::assertArrayNotHasKey('client_secret', $parameters);
        static::assertArrayNotHasKey('client_secret_expires_at', $parameters);
    }

    /**
     * RFC 7591 §3.2.1, RFC 7592 §3
     */
    #[Test]
    public function aRegistrationAnswersTheTokenAndTheUriItWasDrawnFor(): void
    {
        // Given
        $response = new ClientInformationResponse(
            ClientInformationResponse::REGISTERED,
            self::record(),
            self::URI,
            null,
            'the-drawn-token',
        );

        // When
        $parameters = $response->parameters();

        // Then
        static::assertSame('the-drawn-token', $parameters['registration_access_token']);
        static::assertSame(self::URI, $parameters['registration_client_uri']);
    }

    /**
     * RFC 7592 §2.3
     */
    #[Test]
    public function aClientThatReadsItselfIsAnsweredNoTokenAgain(): void
    {
        // Given
        $response = new ClientInformationResponse(ClientInformationResponse::INFORMED, self::record(), self::URI);

        // When
        $parameters = $response->parameters();

        // Then
        static::assertArrayNotHasKey('registration_access_token', $parameters);
    }

    /**
     * RFC 7591 §2, §3.2.1
     */
    #[Test]
    public function itAnswersTheScopesThePolicyWroteForAClientThatNamedNone(): void
    {
        // Given
        $response = new ClientInformationResponse(
            ClientInformationResponse::INFORMED,
            self::record(assigned: [
                'scope' => 'openid profile',
            ]),
            self::URI,
        );

        // When
        $parameters = $response->parameters();

        // Then
        static::assertSame('openid profile', $parameters['scope'] ?? null);
    }

    /**
     * RFC 7591 §3.2.1, RFC 7592 §2.2
     *
     * @param array<string, mixed> $assigned
     * @param array<string, mixed> $provisioned
     */
    #[Test]
    #[DataProvider('provideWhatTheProviderAppliesToAMemberSentAsNull')]
    public function aMemberSentAsNullIsAnsweredWhatTheProviderAppliesToIt(array $assigned, array $provisioned, mixed $applied): void
    {
        // Given
        $response = new ClientInformationResponse(
            ClientInformationResponse::INFORMED,
            self::record(assigned: $assigned, metadata: [
                'redirect_uris' => ['https://rp.example/cb'],
                'scope' => null,
            ]),
            self::URI,
            provisioned: $provisioned,
        );

        // When
        $parameters = $response->parameters();

        // Then
        static::assertSame($applied, $parameters['scope'] ?? null);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>, mixed}>
     */
    public static function provideWhatTheProviderAppliesToAMemberSentAsNull(): iterable
    {
        yield 'provisioned' => [[], ['scope' => 'openid'], 'openid'];

        yield 'written by the policy' => [['scope' => 'openid profile'], [], 'openid profile'];
    }

    /**
     * RFC 7592 §2.2: a member sent as null is a member left out.
     */
    #[Test]
    public function aMemberSentAsNullIsNotAnsweredAsOne(): void
    {
        // Given
        $response = new ClientInformationResponse(
            ClientInformationResponse::INFORMED,
            self::record(metadata: [
                'redirect_uris' => ['https://rp.example/cb'],
                'logo_uri' => null,
            ]),
            self::URI,
        );

        // When
        $parameters = $response->parameters();

        // Then
        static::assertArrayNotHasKey('logo_uri', $parameters);
    }

    /**
     * RFC 7591 §3.2.1
     */
    #[Test]
    public function aValueTheProviderSubstitutesIsAnsweredOverTheOneKept(): void
    {
        // Given
        $response = new ClientInformationResponse(
            ClientInformationResponse::INFORMED,
            self::record(metadata: [
                'redirect_uris' => ['https://rp.example/cb'],
                'tls_client_certificate_bound_access_tokens' => false,
            ]),
            self::URI,
            provisioned: [
                'tls_client_certificate_bound_access_tokens' => true,
            ],
        );

        // When
        $parameters = $response->parameters();

        // Then
        static::assertTrue($parameters['tls_client_certificate_bound_access_tokens'] ?? null);
    }

    /**
     * RFC 7591 §5, RFC 7592 §3
     */
    #[Test]
    public function aMemberReadAsAbsentIsNotAnswered(): void
    {
        // Given
        $response = new ClientInformationResponse(
            ClientInformationResponse::INFORMED,
            self::record(metadata: [
                'redirect_uris' => ['https://rp.example/cb'],
                'client_uri' => 'https://elsewhere.example/',
            ]),
            self::URI,
            absent: ['client_uri'],
        );

        // When
        $parameters = $response->parameters();

        // Then
        static::assertArrayNotHasKey('client_uri', $parameters);
    }

    /**
     * RFC 7592 §2.2, Decision 0043
     *
     * @param array<string, mixed> $assigned
     * @param array<string, mixed>|null $granted
     */
    #[Test]
    #[DataProvider('provideMembersOfTheProvider')]
    public function itAnswersNoMemberOfTheProvider(string $member, array $assigned, ?array $granted): void
    {
        // Given
        $response = new ClientInformationResponse(ClientInformationResponse::INFORMED, self::record(assigned: $assigned, granted: $granted), self::URI);

        // When
        $parameters = $response->parameters();

        // Then
        static::assertArrayNotHasKey($member, $parameters);
    }

    /**
     * @return iterable<string, array{string, array<string, mixed>, array<string, mixed>|null}>
     */
    public static function provideMembersOfTheProvider(): iterable
    {
        yield 'the PKCE exemption the policy wrote' => ['requires_pkce', ['requires_pkce' => false], null];

        yield 'an API the initial access token gave' => ['resources', [], ['resources' => ['https://api.example/invoices']]];
    }

    /**
     * @param array<string, mixed> $assigned
     * @param array<string, mixed>|null $granted
     * @param array<string, mixed>|null $metadata
     */
    private static function record(?ClientSecretInterface $secret = null, array $assigned = [], ?array $granted = null, ?array $metadata = null): ClientRecord
    {
        return new ClientRecord(
            Uuid::v7(),
            Fixtures::tenant(),
            'drawn-identifier',
            $metadata ?? [
                'redirect_uris' => ['https://rp.example/cb'],
            ],
            $assigned,
            $secret,
            DrawnSecret::digestOf(Secrets::draw()),
            Fixtures::now(),
            granted: $granted,
        );
    }
}
