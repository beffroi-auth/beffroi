<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Administration;

use App\Administration\Controller\UserDescriptionController;
use App\Message\TellUserOfCredentialChange;
use function array_filter;
use function array_map;
use App\Doctrine\PersonalData\BlindIndexDerivations;
use function array_values;
use Beffroi\Core\Application\Notification\ChannelChangeNotice;
use Beffroi\Core\Domain\Author\AnAdministrator;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Event\PersonDescribed;
use Beffroi\Core\Domain\Identity\ClaimChange;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Identity\UserSource;
use Beffroi\Core\Port\ChangesOfAPersonInterface;
use Beffroi\Core\Port\UserRepositoryInterface;
use Beffroi\Oidc\Domain\Event\PersonReadByAnAdministrator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use function sprintf;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport;
use Symfony\Component\Uid\Uuid;

/**
 * Decision 0038, RFC 7396: an administrator changes what the account of a person says through the administration API,
 * by a merge patch of the document a read of the person answers, each change a row of the history of the person and
 * the patch an act of theirs, both naming the administrator.
 */
final class AdministrationApiDescriptionTest extends AdministrationTestCase
{
    #[Test]
    public function aPatchChangesWhatTheAccountSaysAndAnswersIt(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $token = $this->administratorToken(self::user('alice'));

        // When
        $response = $this->patch($bob, $token, '{"username": "robert", "claims": {"given_name": "Robert", "email": "robert@example.com"}}');

        // Then
        static::assertSame(
            [Response::HTTP_OK, 'robert', ['given_name' => 'Robert', 'email' => 'robert@example.com', 'email_verified' => false]],
            [$response->getStatusCode(), ...self::members($response, ['username', 'claims'])],
        );
    }

    #[Test]
    public function eachChangeIsARowOfTheHistoryOfThePersonThatNamesTheAdministrator(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $token = $this->administratorToken(self::user('alice'));

        // When
        $this->patch($bob, $token, '{"claims": {"nickname": "Bobby"}}');

        // Then
        static::assertEquals(
            [['nickname', null, 'Bobby', new AnAdministrator(new Subject('alice-subject'))]],
            array_map(
                static fn (ClaimChange $change): array => [$change->claim, $change->was, $change->became, $change->author],
                self::service('test.beffroi.changes', ChangesOfAPersonInterface::class)->lastOf(self::personAgain($bob), 10),
            ),
        );
    }

    #[Test]
    public function thePatchIsAnActOfThePersonThatNamesTheAdministrator(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $token = $this->administratorToken(self::user('alice'));

        // When
        $this->patch($bob, $token, '{"claims": {"nickname": "Bobby", "family_name": "Martin"}}');

        // Then
        static::assertSame([['bob-subject', 'alice-subject']], self::authored(PersonDescribed::NAME));
    }

    /**
     * Decision 0022
     */
    #[Test]
    public function aPatchThatChangesNothingIsAReadOfThePersonThatNamesTheAdministrator(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $token = $this->administratorToken(self::user('alice'));

        // When
        $this->patch($bob, $token, '{"username": "bob"}');

        // Then
        static::assertSame(
            [[['bob-subject', 'alice-subject']], []],
            [self::authored(PersonReadByAnAdministrator::NAME), self::authored(PersonDescribed::NAME)],
        );
    }

    #[Test]
    public function aPatchThatChangesSomethingIsNoReadOfThePerson(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $token = $this->administratorToken(self::user('alice'));

        // When
        $this->patch($bob, $token, '{"claims": {"nickname": "Bobby"}}');

        // Then
        static::assertSame([], self::authored(PersonReadByAnAdministrator::NAME));
    }

    #[Test]
    public function aBodyThatIsNotAMergePatchChangesNothing(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $token = $this->administratorToken(self::user('alice'));

        // When
        $response = $this->patch($bob, $token, '{"claims": {"nickname": "Bobby"}}', 'application/json');

        // Then
        static::assertSame(
            [Response::HTTP_BAD_REQUEST, 'invalid_request', null],
            [$response->getStatusCode(), self::members($response, ['error'])[0], self::personAgain($bob)->profile->nickname],
        );
    }

    #[Test]
    public function aMemberOfTheDocumentNoPatchChangesIsRefused(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $token = $this->administratorToken(self::user('alice'));

        // When
        $response = $this->patch($bob, $token, '{"enabled": false}');

        // Then
        static::assertSame(
            [Response::HTTP_BAD_REQUEST, 'invalid_request', 'A patch changes the "username" and the "claims" of a person, not "enabled".'],
            [$response->getStatusCode(), ...self::members($response, ['error', 'error_description'])],
        );
    }

    #[Test]
    public function aValueRefusedChangesNothingElseThePatchSaid(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $token = $this->administratorToken(self::user('alice'));

        // When
        $response = $this->patch($bob, $token, '{"claims": {"nickname": "Bobby", "birthdate": "the first of May"}}');

        // Then
        static::assertSame(
            [Response::HTTP_BAD_REQUEST, null, []],
            [$response->getStatusCode(), self::personAgain($bob)->profile->nickname, self::authored(PersonDescribed::NAME)],
        );
    }

    /**
     * RFC 5322 §3.4.1: an address written before a local part quoted in part was refused is read, never written again.
     */
    #[Test]
    public function anAddressQuotedInPartThePersonHoldsIsRefusedWhenWrittenAgain(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $bob->changeEmail(EmailAddress::asWritten('"bob".x@acme.example'), true, self::now());
        self::service('test.beffroi.users', UserRepositoryInterface::class)->save($bob);
        $token = $this->administratorToken(self::user('alice'));

        // When
        $response = $this->patch($bob, $token, '{"claims": {"nickname": "Bobby", "email": "\\"Bob\\".x@acme.example"}}');

        // Then
        static::assertSame(
            [Response::HTTP_BAD_REQUEST, null, []],
            [$response->getStatusCode(), self::personAgain($bob)->profile->nickname, self::authored(PersonDescribed::NAME)],
        );
    }

    #[Test]
    public function aUsernameAnotherPersonOfTheTenantHasIsAConflict(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        self::user('carol', 'carol-subject');
        $token = $this->administratorToken(self::user('alice'));

        // When
        $response = $this->patch($bob, $token, '{"username": "carol"}');

        // Then
        static::assertSame(
            [Response::HTTP_CONFLICT, 'conflict', 'bob'],
            [$response->getStatusCode(), self::members($response, ['error'])[0], self::personAgain($bob)->username],
        );
    }

    /**
     * Decision 0063
     */
    #[Test]
    public function aClaimADirectoryHoldsIsRefusedNamingTheDirectory(): void
    {
        // Given
        $bob = self::ofTheDirectory('bob', 'bob@acme.example');
        $token = $this->administratorToken(self::user('alice'));

        // When
        $response = $this->patch($bob, $token, '{"claims": {"given_name": "Robert"}}');

        // Then
        static::assertSame(
            [
                Response::HTTP_BAD_REQUEST,
                'The directory "Entra ID" created this person and holds "given_name": a manual description does not change what its source holds.',
                null,
            ],
            [$response->getStatusCode(), self::members($response, ['error_description'])[0], self::personAgain($bob)->profile->givenName],
        );
    }

    /**
     * Decision 0063
     */
    #[Test]
    #[DataProvider('provideSourcesThatHoldAnAddressAlone')]
    public function anAddressAPersonOfAProviderOrOfADirectoryHoldsIsAConflict(UserSource $source): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        self::holding('carol', 'carol@acme.example', $source);
        $token = $this->administratorToken(self::user('alice'));

        // When
        $response = $this->patch($bob, $token, '{"claims": {"email": "carol@acme.example"}}');

        // Then
        static::assertSame(
            [Response::HTTP_CONFLICT, 'conflict', null],
            [$response->getStatusCode(), self::members($response, ['error'])[0], self::personAgain($bob)->email],
        );
    }

    /**
     * RFC 8265 §3.3, RFC 8264 §4.2.3
     */
    #[Test]
    public function aUsernameTheProfileRefusesIsRefusedAndChangesNothing(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $token = $this->administratorToken(self::user('alice'));

        // When
        $response = $this->patch($bob, $token, '{"username": "bob smith"}');

        // Then
        static::assertSame(
            [Response::HTTP_BAD_REQUEST, 'invalid_request', 'bob'],
            [$response->getStatusCode(), self::members($response, ['error'])[0], self::personAgain($bob)->username],
        );
    }

    /**
     * Decision 0063
     */
    #[Test]
    #[DataProvider('provideSourcesThatHoldAnAddressAlone')]
    public function aPersonIsNotCreatedWithAnAddressAPersonOfAProviderOrOfADirectoryHolds(UserSource $source): void
    {
        // Given
        self::holding('carol', 'carol@acme.example', $source);
        $token = $this->administratorToken(self::user('alice'));

        // When
        $response = $this->api('/users', $token, method: 'POST', content: '{"username": "caroline", "email": "carol@acme.example"}');

        // Then
        static::assertSame(
            [Response::HTTP_CONFLICT, 'conflict', null],
            [
                $response->getStatusCode(),
                self::members($response, ['error'])[0],
                self::service('test.beffroi.users', UserRepositoryInterface::class)->findByUsername(self::tenant(), 'caroline'),
            ],
        );
    }

    /**
     * RFC 8265 §3.3.4, RFC 7644 §5
     */
    #[Test]
    public function aRenameIntoTheUsernameAPairTheReindexSetAsideSharesIsAConflict(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        self::personOf01('carol', 'carol');
        self::personOf01('Carol', 'other-carol');
        self::reindex();
        $token = $this->administratorToken(self::user('alice'));

        // When
        $response = $this->patch($bob, $token, '{"username": "carol"}');

        // Then
        static::assertSame(
            [Response::HTTP_CONFLICT, 'conflict', 'bob'],
            [$response->getStatusCode(), self::members($response, ['error'])[0], self::personAgain($bob)->username],
        );
    }

    /**
     * @return iterable<string, array{UserSource}>
     */
    public static function provideSourcesThatHoldAnAddressAlone(): iterable
    {
        yield 'a directory' => [UserSource::directory('Entra ID', ['email'])];
        yield 'an upstream provider' => [UserSource::upstream('https://idp.acme.example/saml', ['email'])];
    }

    /**
     * Decision 0063
     */
    #[Test]
    public function theAccountNamesItsSourceByItsKindAndItsName(): void
    {
        // Given
        $bob = self::ofTheDirectory('bob', 'bob@acme.example');
        $token = $this->administratorToken(self::user('alice'));

        // When
        $response = $this->patch($bob, $token, '{"claims": {"nickname": "Bobby"}}');

        // Then
        static::assertSame(
            [Response::HTTP_OK, ['kind' => 'directory', 'name' => 'Entra ID']],
            [$response->getStatusCode(), self::members($response, ['source'])[0]],
        );
    }

    /**
     * RFC 8265 §3.3.4
     */
    #[Test]
    public function noPersonIsRenamedWhileTheUsernamesOfTheTenantAreNotAllComparedByTheirForm(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $token = $this->administratorToken(self::user('alice'));
        self::entityManager()
            ->getConnection()
            ->executeStatement('DELETE FROM ' . BlindIndexDerivations::TABLE);

        // When
        $response = $this->patch($bob, $token, '{"username": "bob.martin"}');

        // Then
        static::assertSame(
            [Response::HTTP_SERVICE_UNAVAILABLE, 'temporarily_unavailable', 'bob'],
            [$response->getStatusCode(), self::members($response, ['error'])[0], self::personAgain($bob)->username],
        );
    }

    #[Test]
    public function aPersonTheTenantDoesNotHoldIsNotFound(): void
    {
        // Given
        $token = $this->administratorToken(self::user('alice'));

        // When
        $response = $this->api(
            sprintf('/users/%s', Uuid::v7()->toRfc4122()),
            $token,
            method: 'PATCH',
            content: '{"claims": {"nickname": "Bobby"}}',
            contentType: UserDescriptionController::MERGE_PATCH,
        );

        // Then
        static::assertSame(
            [Response::HTTP_NOT_FOUND, 'not_found', []],
            [$response->getStatusCode(), self::members($response, ['error'])[0], self::authored(PersonDescribed::NAME)],
        );
    }

    /**
     * Decision 0049, NIST SP 800-63A-4 §5.3, CNIL délibération n° 2022-100 point 55
     */
    #[Test]
    public function anAddressThePatchChangesIsToldToTheAddressItReplacedAndToEachChannelOfThePerson(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $bob->changeEmail(new EmailAddress('bob@example.com'), true, self::now());
        self::service('test.beffroi.users', UserRepositoryInterface::class)->save($bob);
        $token = $this->administratorToken(self::user('alice'));

        // When
        $this->patch($bob, $token, '{"claims": {"email": "robert@example.com"}}');

        // Then
        static::assertSame(
            [
                ['web_push',         null],
                ['mail',             null],
                ['sms',              null],
                ['replaced_address', 'bob@example.com'],
            ],
            array_map(
                static fn (TellUserOfCredentialChange $notice): array => [$notice->channel, $notice->change->replaced?->value],
                $this->channelChangesQueued(),
            ),
        );
    }

    /**
     * Decision 0049, NIST SP 800-63A-4 §5.3
     */
    #[Test]
    public function aVerificationThePatchTakesAwayIsToldToTheAddressThatWasVerified(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $bob->changeEmail(new EmailAddress('bob@example.com'), true, self::now());
        self::service('test.beffroi.users', UserRepositoryInterface::class)->save($bob);
        $token = $this->administratorToken(self::user('alice'));

        // When
        $this->patch($bob, $token, '{"claims": {"email_verified": false}}');

        // Then
        static::assertSame(
            [['replaced_address', 'bob@example.com']],
            array_values(array_map(
                static fn (TellUserOfCredentialChange $notice): array => [$notice->channel, $notice->change->replaced?->value],
                array_filter($this->channelChangesQueued(), static fn (TellUserOfCredentialChange $notice): bool => $notice->change->replaced !== null),
            )),
        );
    }

    /**
     * Decision 0049
     */
    #[Test]
    public function aPatchThatLeavesTheChannelsAsTheyWereTellsNothing(): void
    {
        // Given
        $bob = self::user('bob', 'bob-subject');
        $token = $this->administratorToken(self::user('alice'));

        // When
        $this->patch($bob, $token, '{"claims": {"nickname": "Bobby"}}');

        // Then
        static::assertSame([], $this->channelChangesQueued());
    }

    /**
     * @return list<TellUserOfCredentialChange> the notices of a change of a channel the process of the API queued
     */
    private function channelChangesQueued(): array
    {
        $notices = [];
        foreach ($this->administrationService('test.beffroi.notification_queue', InMemoryTransport::class)->getSent() as $envelope) {
            $message = $envelope->getMessage();
            if ($message instanceof TellUserOfCredentialChange && $message->change->act === ChannelChangeNotice::ACT) {
                $notices[] = $message;
            }
        }

        return $notices;
    }

    private static function holding(string $username, string $address, UserSource $source): void
    {
        self::service('test.beffroi.users', UserRepositoryInterface::class)
            ->save(User::create(
                Uuid::v7(),
                self::tenant(),
                new Subject($username . '-subject'),
                $username,
                self::now(),
                new EmailAddress($address),
                true,
                $source,
            ));
    }

    private static function ofTheDirectory(string $username, string $address): User
    {
        $person = User::create(
            Uuid::v7(),
            self::tenant(),
            new Subject($username . '-subject'),
            $username,
            self::now(),
            new EmailAddress($address),
            true,
            UserSource::directory('Entra ID', ['email', 'given_name']),
        );
        self::service('test.beffroi.users', UserRepositoryInterface::class)->save($person);

        return $person;
    }

    private function patch(User $person, string $token, string $patch, string $contentType = UserDescriptionController::MERGE_PATCH): Response
    {
        return $this->api(
            sprintf('/users/%s', $person->id->toRfc4122()),
            $token,
            method: 'PATCH',
            content: $patch,
            contentType: $contentType,
        );
    }
}
