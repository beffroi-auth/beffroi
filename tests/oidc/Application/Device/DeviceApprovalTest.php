<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Application\Device;

use function array_map;
use Beffroi\Core\Bridge\InMemory\InMemoryCredentialRepository;
use Beffroi\Core\Domain\Session\AuthenticationContextClass;
use Beffroi\Core\Domain\Session\AuthenticationMethod;
use Beffroi\Core\Domain\Session\AuthenticationProofs;
use Beffroi\Core\Domain\Session\AuthenticationSession;
use Beffroi\Core\Domain\Session\RequestContext;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Bridge\Uid\SymfonyUuidGenerator;
use Beffroi\Core\Tests\Fixture\FakePasswordHasher;
use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Core\Tests\Fixture\RecordingEventDispatcher;
use Beffroi\Oidc\Application\Ciba\ApprovalAuthenticationRequirement;
use Beffroi\Oidc\Application\Consent\ConsentGranting;
use Beffroi\Oidc\Application\Device\DeviceApproval;
use Beffroi\Oidc\Bridge\InMemory\InMemoryConsentRepository;
use Beffroi\Oidc\Bridge\InMemory\InMemoryDeviceAuthorizationRecordRepository;
use Beffroi\Oidc\Domain\Client\Client;
use Beffroi\Oidc\Domain\Device\DeviceAuthorizationRecord;
use Beffroi\Oidc\Domain\Device\UserCode;
use Beffroi\Oidc\Domain\Event\ConsentGranted;
use Beffroi\Oidc\Domain\Scope\Scope;
use Beffroi\Oidc\Domain\Scope\Scopes;
use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use Beffroi\Oidc\Exception\LogicException;
use Beffroi\Oidc\Tests\Fixture\Clients;
use Beffroi\Oidc\Tests\Fixture\Logins;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Uid\Uuid;

/**
 * RFC 8628 §3.3, §5.1
 */
final class DeviceApprovalTest extends TestCase
{
    private const string CODE = 'BCDFGHJK';

    private Tenant $tenant;

    private Client $client;

    private AuthenticationSession $session;

    private RequestContext $context;

    private InMemoryDeviceAuthorizationRecordRepository $records;

    private InMemoryConsentRepository $consents;

    private RecordingEventDispatcher $events;

    private MockClock $clock;

    private InMemoryCredentialRepository $credentials;

    private DeviceApproval $approval;

    protected function setUp(): void
    {
        $this->tenant = Fixtures::tenant();
        $this->client = Clients::appliance($this->tenant, new FakePasswordHasher()->hash(Clients::SECRET));
        $this->clock = new MockClock('2026-09-26T09:00:00+00:00');
        $this->session = Fixtures::session(Fixtures::user($this->tenant), $this->clock->now());
        $this->context = Fixtures::context($this->clock->now());
        $this->records = new InMemoryDeviceAuthorizationRecordRepository();
        $this->consents = new InMemoryConsentRepository();
        $this->events = new RecordingEventDispatcher();
        $this->credentials = new InMemoryCredentialRepository();
        $this->approval = new DeviceApproval(
            $this->records,
            new ConsentGranting($this->consents, new SymfonyUuidGenerator(), $this->events),
            $this->clock,
        );
    }

    /**
     * RFC 8628 §6.1
     */
    #[Test]
    #[DataProvider('provideCodesAsTheyAreTyped')]
    public function itFindsTheRequestWhateverWayTheCodeWasTyped(string $typed): void
    {
        // Given
        $record = $this->record();

        // When
        $found = $this->approval->awaitingAnAnswer($this->tenant, $typed);

        // Then
        static::assertSame($record, $found);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideCodesAsTheyAreTyped(): iterable
    {
        yield 'as it was shown' => ['BCDF-GHJK'];
        yield 'bare' => ['BCDFGHJK'];
        yield 'in lower case' => ['bcdf-ghjk'];
        yield 'with spaces around it' => [' BCDF GHJK '];
    }

    /**
     * RFC 8628 §5.1
     */
    #[Test]
    #[DataProvider('provideCodesThatNameNothingToAnswer')]
    public function aCodeThatNamesNoRequestAwaitingAnAnswerFindsNothing(string $state): void
    {
        // Given
        $record = $this->record();
        match ($state) {
            'expired' => $this->clock->modify('+601 seconds'),
            'approved' => $this->approval->approve($record, $this->session, $this->context),
            'refused' => $this->approval->deny($record),
            'spent' => $record->consume($this->clock->now()),
            default => null,
        };

        // When
        $found = $this->approval->awaitingAnAnswer($this->tenant, $state === 'unknown' ? 'ZXWVTSRQ' : self::CODE);

        // Then
        static::assertNull($found);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideCodesThatNameNothingToAnswer(): iterable
    {
        yield 'a code nobody ever issued' => ['unknown'];
        yield 'a code past its lifetime' => ['expired'];
        yield 'a code already approved' => ['approved'];
        yield 'a code already refused' => ['refused'];
        yield 'a code already spent' => ['spent'];
    }

    #[Test]
    #[DataProvider('provideValuesThatAreNotACode')]
    public function aValueThatIsNotACodeOfThisProviderFindsNothing(string $typed): void
    {
        // Given
        $this->record();

        // When
        $found = $this->approval->awaitingAnAnswer($this->tenant, $typed);

        // Then
        static::assertNull($found);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideValuesThatAreNotACode(): iterable
    {
        yield 'nothing' => [''];
        yield 'too short' => ['BCDFGHJ'];
        yield 'a character of no alphabet of ours' => ['BCDFGHJ1'];
        yield 'a whole sentence' => ['give me a token please'];
    }

    #[Test]
    public function aRequestOfAnotherTenantIsUnknown(): void
    {
        // Given
        $this->record();

        // When
        $found = $this->approval->awaitingAnAnswer(Fixtures::tenant('other', 'https://other.test'), self::CODE);

        // Then
        static::assertNull($found);
    }

    /**
     * RFC 8628 §3.3
     */
    #[Test]
    public function approvingRecordsTheConsentAndFreezesTheSession(): void
    {
        // Given
        $record = $this->record();

        // When
        $this->approval->approve($record, $this->session, $this->context);

        // Then
        static::assertTrue($record->isApproved());
        static::assertSame($this->session, $record->session);
        $consent = $this->consents->findActive($this->session->user, $this->client) ?? static::fail('The approval recorded no consent.');
        static::assertTrue($consent->scopes->covers($record->scopes));
    }

    /**
     * Architecture §4.3
     */
    #[Test]
    public function theConsentIsAnnouncedOnceWithTheRequestContext(): void
    {
        // Given
        $record = $this->record();

        // When
        $this->approval->approve($record, $this->session, $this->context);

        // Then
        $granted = $this->events->of(ConsentGranted::class);
        static::assertCount(1, $granted);
        static::assertSame($this->context, $granted[0]->context);
    }

    /**
     * RFC 8628 §3.5
     */
    #[Test]
    public function refusingEndsTheRequestAndRecordsNoConsent(): void
    {
        // Given
        $record = $this->record();

        // When
        $this->approval->deny($record);

        // Then
        static::assertTrue($record->isDenied());
        static::assertEquals($this->clock->now(), $record->deniedAt);
        static::assertNull($this->consents->findActive($this->session->user, $this->client));
        static::assertSame([], $this->events->of(ConsentGranted::class));
    }

    /**
     * OIDC Registration §2, RFC 8628 §3.3
     */
    #[Test]
    #[DataProvider('provideAgesOfTheSession')]
    public function aSessionOlderThanTheDefaultMaxAgeOfTheClientIsAskedToAuthenticateAgain(string $authenticatedAt, bool $asked): void
    {
        // Given
        $this->client = Clients::appliance($this->tenant, new FakePasswordHasher()->hash(Clients::SECRET), defaultMaxAge: 60);
        $record = $this->record();
        $session = Fixtures::session(Fixtures::user($this->tenant), $this->clock->now()->modify($authenticatedAt));

        // When / Then
        static::assertSame($asked, $this->heldToTheClient()->asksToAuthenticateAgain($record, $session));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function provideAgesOfTheSession(): iterable
    {
        yield 'a second older than the default' => ['-61 seconds', true];
        yield 'as old as the default' => ['-60 seconds', false];
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function anApprovalByASessionOlderThanTheDefaultIsRefused(): void
    {
        // Given
        $this->client = Clients::appliance($this->tenant, new FakePasswordHasher()->hash(Clients::SECRET), defaultMaxAge: 60);
        $record = $this->record();

        // Then
        $this->expectException(LogicException::class);
        $this->expectExceptionMessageIs('A device authorization request is approved by a session no older than its client allows; the page that answers it reads asksToAuthenticateAgain() first.');

        // When
        $this->heldToTheClient()->approve(
            $record,
            Fixtures::session(Fixtures::user($this->tenant), $this->clock->now()->modify('-61 seconds')),
            $this->context,
        );
    }

    /**
     * OIDC Registration §2, Decision 0010
     */
    #[Test]
    public function aSessionThatProvesNoClassTheClientRegisteredOwesOneMoreProof(): void
    {
        // Given
        $this->client = Clients::appliance($this->tenant, new FakePasswordHasher()->hash(Clients::SECRET), defaultAcrValues: ['phr']);
        $record = $this->record();
        $this->credentials->save(Fixtures::passkey($this->session->user));

        // When
        $stepUp = $this->heldToTheClient()->stepUpFor($record, $this->session) ?? static::fail('The session owes no proof.');

        // Then
        static::assertSame(['phr'], array_map(static fn (AuthenticationContextClass $class): string => $class->value, $stepUp->classes));
        static::assertSame(['passkey'], $stepUp->kinds());
    }

    /**
     * Decision 0010
     */
    #[Test]
    public function anApprovalBySuchASessionIsRefused(): void
    {
        // Given
        $this->client = Clients::appliance($this->tenant, new FakePasswordHasher()->hash(Clients::SECRET), defaultAcrValues: ['phr']);
        $record = $this->record();
        $this->credentials->save(Fixtures::passkey($this->session->user));

        // Then
        $this->expectException(LogicException::class);
        $this->expectExceptionMessageIs('A device authorization request is approved by a session that proves what its client asks for; the page that answers it reads stepUpFor() first.');

        // When
        $this->heldToTheClient()->approve($record, $this->session, $this->context);
    }

    /**
     * OIDC Core §2, OIDC Registration §2
     */
    #[Test]
    public function theTokensNameTheDefaultClassTheSessionSatisfies(): void
    {
        // Given
        $this->client = Clients::appliance($this->tenant, new FakePasswordHasher()->hash(Clients::SECRET), defaultAcrValues: ['1']);
        $record = $this->record();
        $now = $this->clock->now();
        $session = Fixtures::session(
            Fixtures::user($this->tenant),
            $now,
            AuthenticationProofs::of(AuthenticationMethod::password(), $now)->with(new AuthenticationMethod(AuthenticationMethod::ONE_TIME_PASSWORD), $now),
        );

        // When
        $this->heldToTheClient()->approve($record, $session, $this->context);

        // Then
        static::assertSame('1', $record->authentication?->contextClass);
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function anApprovalBuiltWithoutTheRequirementTakesASessionOfAnyAge(): void
    {
        // Given
        $this->client = Clients::appliance($this->tenant, new FakePasswordHasher()->hash(Clients::SECRET), defaultMaxAge: 60);
        $record = $this->record();

        // When
        $this->approval->approve($record, Fixtures::session(Fixtures::user($this->tenant), $this->clock->now()->modify('-1 day')), $this->context);

        // Then
        static::assertTrue($record->isApproved());
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aProofGivenSinceThePersonWasAskedMeetsTheDefaultOfThatApproval(): void
    {
        // Given
        $this->client = Clients::appliance($this->tenant, new FakePasswordHasher()->hash(Clients::SECRET), defaultMaxAge: 0);
        $record = $this->record();
        $askedAt = $this->clock->now();
        $session = Fixtures::session(Fixtures::user($this->tenant), $askedAt);
        $this->clock->modify('+5 seconds');

        // When / Then
        static::assertFalse($this->heldToTheClient()->asksToAuthenticateAgain($record, $session, $askedAt));
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aProofGivenBeforeThePersonWasAskedDoesNotMeetTheDefault(): void
    {
        // Given
        $this->client = Clients::appliance($this->tenant, new FakePasswordHasher()->hash(Clients::SECRET), defaultMaxAge: 0);
        $record = $this->record();
        $session = Fixtures::session(Fixtures::user($this->tenant), $this->clock->now()->modify('-1 second'));
        $askedAt = $this->clock->now();
        $this->clock->modify('+5 seconds');

        // When / Then
        static::assertTrue($this->heldToTheClient()->asksToAuthenticateAgain($record, $session, $askedAt));
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function anApprovalByASessionSignedInAgainSinceThePersonWasAskedGoesThrough(): void
    {
        // Given
        $this->client = Clients::appliance($this->tenant, new FakePasswordHasher()->hash(Clients::SECRET), defaultMaxAge: 0);
        $record = $this->record();
        $askedAt = $this->clock->now();
        $session = Fixtures::session(Fixtures::user($this->tenant), $askedAt);
        $this->clock->modify('+5 seconds');

        // When
        $this->heldToTheClient()->approve($record, $session, $this->context, $askedAt);

        // Then
        static::assertTrue($record->isApproved());
    }

    private function heldToTheClient(): DeviceApproval
    {
        return new DeviceApproval(
            $this->records,
            new ConsentGranting($this->consents, new SymfonyUuidGenerator(), $this->events),
            $this->clock,
            new ApprovalAuthenticationRequirement(Logins::passwordAndPasskey(), $this->credentials),
        );
    }

    private function record(): DeviceAuthorizationRecord
    {
        $record = new DeviceAuthorizationRecord(
            DrawnSecret::digestOf('the-device-code'),
            UserCode::hashOf(self::CODE),
            Uuid::v7(),
            $this->client,
            new Scopes([new Scope('openid'), new Scope('profile')]),
            null,
            $this->context,
            $this->clock->now(),
            $this->clock->now()->modify('+600 seconds'),
        );
        $this->records->save($record);

        return $record;
    }
}
