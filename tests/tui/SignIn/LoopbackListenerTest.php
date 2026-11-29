<?php

declare(strict_types=1);

namespace Beffroi\Tui\Tests\SignIn;

use Amp\ByteStream\StreamException;
use Amp\Future;
use Amp\Socket\ResourceServerSocketFactory;
use Amp\Socket\Socket;
use Amp\TimeoutCancellation;
use function Amp\async;
use function Amp\ByteStream\buffer;
use function Amp\Socket\connect;
use function Amp\Socket\listen;
use Beffroi\Tui\Protocol\AuthorizationResponse;
use Beffroi\Tui\SignIn\CannotListenException;
use Beffroi\Tui\SignIn\LoopbackListener;
use Beffroi\Tui\Tests\Fixture\LoopbackInterfaces;
use function explode;
use function implode;
use function parse_url;
use const PHP_URL_PORT;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function sprintf;

/**
 * RFC 8252 §7.3 and §8.3: the response comes back to the loopback interface, at a port the system hands the sign-in
 * and at the path the client registered, and the listener waits for the response to the request and for nothing
 * else.
 */
final class LoopbackListenerTest extends TestCase
{
    private const string CALLBACK = 'http://127.0.0.1/callback';

    private const string STATE = 'drawn-state';

    private const string RESPONSE = "GET /callback?code=c&state=drawn-state&iss=https%3A%2F%2Fop.example HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

    private LoopbackListener $listener;

    /**
     * @var Future<string>
     */
    private Future $redirection;

    protected function setUp(): void
    {
        $listener = LoopbackListener::on([self::CALLBACK], '<p>back</p>', new ResourceServerSocketFactory());
        $this->listener = $listener;
        $this->redirection = async(static fn (): string => $listener->awaitRedirection(
            static fn (string $query): bool => AuthorizationResponse::carriesState($query, self::STATE),
        ));
    }

    protected function tearDown(): void
    {
        $this->listener->close();
    }

    #[Test]
    public function theQueryOfTheResponseIsWhatTheListenerWaitedFor(): void
    {
        // When
        $this->browse(self::RESPONSE);

        // Then
        static::assertSame('code=c&state=drawn-state&iss=https%3A%2F%2Fop.example', $this->redirection->await(new TimeoutCancellation(5)));
    }

    /**
     * Anything but the response is answered and changes nothing: the listener still waits for it.
     */
    #[Test]
    #[DataProvider('provideStrayRequests')]
    public function aStrayRequestIsAnsweredAndTheListenerKeepsWaiting(string $stray, string $status): void
    {
        // When
        $answer = $this->browse($stray);
        $this->browse(self::RESPONSE);

        // Then
        static::assertSame([$status, 'code=c&state=drawn-state&iss=https%3A%2F%2Fop.example'], [
            explode("\r\n", $answer)[0],
            $this->redirection->await(new TimeoutCancellation(5)),
        ]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideStrayRequests(): iterable
    {
        yield 'another path' => ["GET /favicon.ico HTTP/1.1\r\n\r\n", 'HTTP/1.1 404 Not Found'];
        yield 'a path that starts the same' => ["GET /callbacks?state=drawn-state HTTP/1.1\r\n\r\n", 'HTTP/1.1 404 Not Found'];
        yield 'another method' => ["POST /callback?state=drawn-state HTTP/1.1\r\nContent-Length: 0\r\n\r\n", 'HTTP/1.1 404 Not Found'];
        yield 'no request line' => ["hello\r\n\r\n", 'HTTP/1.1 404 Not Found'];
        yield 'the path without the state, which anybody on this machine can send' => ["GET /callback HTTP/1.1\r\n\r\n", 'HTTP/1.1 400 Bad Request'];
        yield 'the path with another state' => ["GET /callback?code=forged&state=guessed HTTP/1.1\r\n\r\n", 'HTTP/1.1 400 Bad Request'];
        yield 'the state written twice' => ["GET /callback?state=drawn-state&state=other HTTP/1.1\r\n\r\n", 'HTTP/1.1 400 Bad Request'];
    }

    /**
     * The page refers nothing, loads nothing, is kept by nobody and is framed by nobody: the code in its URL goes
     * nowhere else.
     */
    #[Test]
    public function thePageOfTheResponseLeaksNothing(): void
    {
        // When
        $answer = $this->browse(self::RESPONSE);

        // Then
        static::assertSame(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 11\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n<p>back</p>",
            $answer,
        );
    }

    /**
     * Each connection holds a fiber and a descriptor for a few seconds at most, and a few dozen of them at a time.
     */
    #[Test]
    public function aConnectionBeyondTheFewDozenOpenAtATimeIsClosedUnanswered(): void
    {
        // Given
        $idle = [];
        for ($connection = 0; $connection < 32; ++$connection) {
            $idle[] = $this->connect();
        }

        // When
        $answer = $this->browse(self::RESPONSE);

        // Then
        foreach ($idle as $socket) {
            $socket->close();
        }
        static::assertSame('', $answer);
    }

    /**
     * RFC 8252 §7.3
     */
    #[Test]
    public function theRedirectUriIsTheRegisteredOneAtThePortTheSystemHandedOver(): void
    {
        // When / Then
        static::assertMatchesRegularExpression('#^http://127\.0\.0\.1:[1-9][0-9]*/callback$#D', $this->listener->redirectUri);
    }

    /**
     * RFC 8252 §7.3
     */
    #[Test]
    public function aPortARedirectUriNamesIsListenedOnWhileNothingElseHoldsIt(): void
    {
        // Given
        $port = self::aPortNothingHolds();

        // When
        $listener = LoopbackListener::on([sprintf('http://127.0.0.1:%d/callback', $port)], '', new ResourceServerSocketFactory());

        // Then
        $listener->close();
        static::assertSame(sprintf('http://127.0.0.1:%d/callback', $port), $listener->redirectUri);
    }

    /**
     * RFC 8252 §7.3
     */
    #[Test]
    public function aPortARedirectUriNamesThatAnotherProgramHoldsGivesWayToOneTheSystemHandsOver(): void
    {
        // Given
        $taken = listen('127.0.0.1:0');
        $port = (int) explode(':', $taken->getAddress()->toString())[1];

        // When
        $listener = LoopbackListener::on([sprintf('http://127.0.0.1:%d/callback', $port)], '', new ResourceServerSocketFactory());

        // Then
        $listener->close();
        $taken->close();
        static::assertNotSame($port, parse_url($listener->redirectUri, PHP_URL_PORT));
    }

    /**
     * RFC 8252 §7.3
     *
     * @param non-empty-list<string> $registered
     * @param list<string> $hosts
     * @param non-empty-string $expected
     */
    #[Test]
    #[DataProvider('provideLoopbackInterfaces')]
    public function theFirstRegisteredAddressTheMachineHasIsListenedOn(array $registered, array $hosts, string $expected): void
    {
        // When
        $listener = LoopbackListener::on($registered, '', new LoopbackInterfaces($hosts));

        // Then
        $listener->close();
        static::assertStringStartsWith($expected, $listener->redirectUri);
    }

    /**
     * @return iterable<string, array{non-empty-list<string>, list<string>, non-empty-string}>
     */
    public static function provideLoopbackInterfaces(): iterable
    {
        yield 'both there' => [['http://127.0.0.1/callback', 'http://[::1]/callback'], ['127.0.0.1', '[::1]'], 'http://127.0.0.1:'];
        yield 'the first one missing' => [['http://[::1]/callback', 'http://127.0.0.1/callback'], ['127.0.0.1'], 'http://127.0.0.1:'];
    }

    #[Test]
    public function aMachineWhoseLoopbackInterfaceHasNoneOfTheAddressesIsNotListenedOn(): void
    {
        // Then
        $this->expectException(CannotListenException::class);
        $this->expectExceptionMessageIsOrContains('Nothing can listen on the loopback interface of this machine: 127.0.0.1, Could not create server');

        // When
        LoopbackListener::on(['http://127.0.0.1/callback', 'http://[::1]/callback'], '', new LoopbackInterfaces([]));
    }

    /**
     * RFC 8252 §7.3 and §8.3: the loopback interface by its IP literal, over HTTP.
     *
     * @param non-empty-list<string> $redirectUris
     */
    #[Test]
    #[DataProvider('provideAddressesThatAreNotTheLoopbackInterface')]
    public function anAddressThatIsNotTheLoopbackInterfaceIsNotListenedOn(array $redirectUris): void
    {
        // Given
        $interfaces = new LoopbackInterfaces(['127.0.0.1', '[::1]']);

        // When
        try {
            LoopbackListener::on($redirectUris, '', $interfaces);
            static::fail('An address that is not the loopback interface was listened on.');
        } catch (CannotListenException) {
        }

        // Then
        static::assertSame([], $interfaces->opened);
    }

    /**
     * @return iterable<string, array{non-empty-list<string>}>
     */
    public static function provideAddressesThatAreNotTheLoopbackInterface(): iterable
    {
        yield 'a name' => [['http://localhost:47613/callback']];
        yield 'HTTPS' => [['https://127.0.0.1:47613/callback']];
        yield 'another address' => [['http://192.0.2.1:47613/callback']];
        yield 'a name after the literal' => [['http://127.0.0.1/callback', 'http://localhost/callback']];
    }

    /**
     * RFC 8252 §7.3
     */
    #[Test]
    public function aClientRegistersOnePathOnEachLoopbackLiteral(): void
    {
        // When
        $redirectUris = LoopbackListener::redirectUrisToRegister();

        // Then
        static::assertMatchesRegularExpression('#^http://127\.0\.0\.1(/callback/[A-Za-z0-9_-]{43})\nhttp://\[::1\]\1$#D', implode("\n", $redirectUris));
    }

    /**
     * RFC 8252 §8.10
     */
    #[Test]
    public function eachRegistrationDrawsItsOwnPath(): void
    {
        // When / Then
        static::assertNotSame(LoopbackListener::redirectUrisToRegister(), LoopbackListener::redirectUrisToRegister());
    }

    private static function aPortNothingHolds(): int
    {
        $free = listen('127.0.0.1:0');
        $port = (int) explode(':', $free->getAddress()->toString())[1];
        $free->close();

        return $port;
    }

    private function connect(): Socket
    {
        return connect(sprintf('127.0.0.1:%d', (int) parse_url($this->listener->redirectUri, PHP_URL_PORT)));
    }

    private function browse(string $request): string
    {
        $socket = $this->connect();

        try {
            $socket->write($request);
        } catch (StreamException) {
            // a connection the listener closed unanswered takes nothing
        }

        return buffer($socket, new TimeoutCancellation(5));
    }
}
