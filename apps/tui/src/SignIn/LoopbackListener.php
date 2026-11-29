<?php

declare(strict_types=1);

namespace Beffroi\Tui\SignIn;

use Amp\Cancellation;
use Amp\CancelledException;
use Amp\DeferredFuture;
use Amp\Socket\InternetAddress;
use Amp\Socket\ServerSocket;
use Amp\Socket\ServerSocketFactory;
use Amp\Socket\Socket;
use Amp\Socket\SocketException;
use Amp\TimeoutCancellation;
use function Amp\async;
use Beffroi\Tui\Protocol\Drawn;
use function array_map;
use Closure;
use function count;
use function explode;
use function implode;
use function in_array;
use function is_int;
use function is_string;
use function parse_url;
use function sprintf;
use function str_contains;
use function strlen;
use function strstr;
use function substr;
use Throwable;

/**
 * Where the browser brings the authorization response back to this program (RFC 8252 §7.3): the loopback
 * interface named by its IP literal and never by a name (§8.3), at the first address the client registered that
 * the machine lets it listen on, IPv4 before IPv6, bound on that interface alone, and answering the one
 * redirection it waits for. A redirect URI that names a port is listened on at that port while nothing else holds
 * it, so that a provider holding the client to that port still answers it; otherwise, and for a redirect URI with
 * no port, at a port the system hands this sign-in. The redirect URI of the sign-in is the registered one at the
 * address and the port listened on, which the provider lets differ from the port the client registered.
 *
 * The port is one anybody on this machine can see and reach, a local process as much as a page the browser shows,
 * so what reaches it is the response only when the caller says so, which it does by the state of the request
 * (RFC 6749 §10.12): a request without it is answered 400 and the listener goes on waiting, rather than end the
 * sign-in on whatever came first. Anything else is answered and forgotten too: another path or another method is a
 * 404, a request that does not finish its head within a few seconds or within a few kilobytes is dropped, each
 * connection is served by itself, so that one a browser opens ahead and never uses does not hold up the one that
 * carries the response, and beyond a few dozen at a time a connection is closed unanswered. The page the browser
 * is answered says nothing of the response, refers nothing, loads nothing and may be framed by nobody, so the code
 * in its URL goes nowhere else.
 */
final readonly class LoopbackListener
{
    private const int MAXIMUM_HEAD = 8192;

    private const float READ_TIMEOUT = 5.0;

    private const int MAXIMUM_CONNECTIONS = 32;

    /**
     * RFC 8252 §7.3, in the order a sign-in tries them
     *
     * @var list<string>
     */
    private const array LOOPBACK_LITERALS = ['127.0.0.1', '[::1]'];

    private const string CALLBACK = '/callback/';

    /**
     * @param string $redirectUri the redirect URI of this sign-in: the registered one, at the address and the port listened on
     */
    private function __construct(
        private ServerSocket $server,
        public string $redirectUri,
        private string $path,
        private string $page,
    ) {
    }

    /**
     * The redirect URIs a client registers to be answered here: a path drawn for this registration on each literal
     * of the loopback interface, and no port, which the system hands each sign-in. The path keeps two
     * registrations, and so two providers, from sharing a redirect URI once the port no longer tells them apart
     * (RFC 8252 §8.10).
     *
     * @return non-empty-list<string>
     */
    public static function redirectUrisToRegister(): array
    {
        $path = self::CALLBACK . Drawn::value();

        return array_map(static fn (string $literal): string => sprintf('http://%s%s', $literal, $path), self::LOOPBACK_LITERALS);
    }

    /**
     * Binds the address of the first redirect URI the system lets this program listen on.
     *
     * @param non-empty-list<string> $redirectUris the redirect URIs the client registered, in the order they are tried
     * @param string $page the HTML the browser is answered once it brought the response back
     *
     * @throws CannotListenException when a URI is not one of the loopback interface, or none of their addresses can be listened on
     */
    public static function on(array $redirectUris, string $page, ServerSocketFactory $sockets): self
    {
        $addresses = array_map(self::addressOf(...), $redirectUris);
        $refusals = [];
        $previous = null;
        foreach ($addresses as [$host, $registeredPort, $path]) {
            try {
                $server = self::listen($sockets, $host, $registeredPort);
            } catch (SocketException $exception) {
                $refusals[] = sprintf('%s, %s', $host, $exception->getMessage());
                $previous = $exception;

                continue;
            }
            $address = $server->getAddress();
            $port = $address instanceof InternetAddress ? $address->getPort() : 0;

            return new self($server, sprintf('http://%s:%d%s', $host, $port, $path), $path, $page);
        }

        throw new CannotListenException(
            sprintf('Nothing can listen on the loopback interface of this machine: %s', implode('; ', $refusals)),
            previous: $previous,
        );
    }

    /**
     * The query of the first request that reaches the registered path and is the response, then the listener is
     * closed.
     *
     * @param Closure(string): bool $isTheResponse whether a query is the response awaited
     *
     * @throws CancelledException when the cancellation is cancelled first
     * @throws CannotListenException when the listener stops accepting connections
     */
    public function awaitRedirection(Closure $isTheResponse, ?Cancellation $cancellation = null): string
    {
        /** @var DeferredFuture<string> $redirection */
        $redirection = new DeferredFuture();
        $open = 0;
        async(function () use ($redirection, $isTheResponse, &$open): void {
            try {
                while (! $redirection->isComplete() && ($socket = $this->server->accept()) !== null) {
                    if ($open >= self::MAXIMUM_CONNECTIONS) {
                        $socket->close();

                        continue;
                    }
                    ++$open;
                    async(function () use ($socket, $redirection, $isTheResponse, &$open): void {
                        try {
                            $this->serve($socket, $redirection, $isTheResponse);
                        } finally {
                            --$open;
                        }
                    });
                }
            } catch (Throwable $exception) {
                if (! $redirection->isComplete()) {
                    $redirection->error(
                        new CannotListenException(sprintf('The loopback interface stopped answering: %s', $exception->getMessage()), previous: $exception),
                    );
                }
            }
        });

        try {
            return $redirection->getFuture()->await($cancellation);
        } finally {
            $this->close();
        }
    }

    public function close(): void
    {
        if (! $this->server->isClosed()) {
            $this->server->close();
        }
    }

    /**
     * @param DeferredFuture<string> $redirection
     * @param Closure(string): bool  $isTheResponse
     */
    private function serve(Socket $socket, DeferredFuture $redirection, Closure $isTheResponse): void
    {
        try {
            $head = self::headOf($socket);
            [$method, $path, $query] = $head === null ? ['', '', ''] : self::requestOf($head);
            if ($method !== 'GET' || $path !== $this->path) {
                $socket->write(self::response('404 Not Found', ''));

                return;
            }
            if ($redirection->isComplete() || ! $isTheResponse($query)) {
                $socket->write(self::response('400 Bad Request', ''));

                return;
            }
            $socket->write(self::response('200 OK', $this->page));
            $redirection->complete($query);
        } catch (Throwable) {
            // a connection that broke off is one that brought nothing
        } finally {
            $socket->close();
        }
    }

    /**
     * The port a redirect URI names while nothing else holds it, and otherwise port 0, which asks the system for a
     * port free now.
     *
     * @throws SocketException when the address cannot be listened on at all
     */
    private static function listen(ServerSocketFactory $sockets, string $host, int $registeredPort): ServerSocket
    {
        if ($registeredPort > 0) {
            try {
                return $sockets->listen(sprintf('%s:%d', $host, $registeredPort));
            } catch (SocketException) {
                // another program holds it, and the provider lets another port through
            }
        }

        return $sockets->listen(sprintf('%s:0', $host));
    }

    /**
     * The host of a redirect URI, the port it names, 0 when it names none, and its path.
     *
     * @return array{string, int, string}
     *
     * @throws CannotListenException when the URI is not one of the loopback interface named by its IP literal
     */
    private static function addressOf(string $redirectUri): array
    {
        $parts = parse_url($redirectUri);
        $host = is_string($parts['host'] ?? null) ? $parts['host'] : '';
        if (($parts['scheme'] ?? null) !== 'http' || ! in_array($host, self::LOOPBACK_LITERALS, true)) {
            throw new CannotListenException(sprintf(
                '"%s" is not an address of the loopback interface named by its IP literal (RFC 8252 §7.3, §8.3).',
                $redirectUri,
            ));
        }

        return [$host, is_int($parts['port'] ?? null) ? $parts['port'] : 0, is_string($parts['path'] ?? null) ? $parts['path'] : '/'];
    }

    /**
     * The request line and the headers, or null when they do not end within the bounds.
     */
    private static function headOf(Socket $socket): ?string
    {
        $head = '';
        $cancellation = new TimeoutCancellation(self::READ_TIMEOUT);
        while (! str_contains($head, "\r\n\r\n")) {
            $chunk = $socket->read($cancellation);
            if ($chunk === null || strlen($head .= $chunk) > self::MAXIMUM_HEAD) {
                return null;
            }
        }

        return $head;
    }

    /**
     * The method, the path and the query of the request line (RFC 9112 §3), none of them when it is not one.
     *
     * @return array{string, string, string}
     */
    private static function requestOf(string $head): array
    {
        $line = strstr($head, "\r\n", true);
        $parts = explode(' ', $line === false ? $head : $line);
        if (count($parts) !== 3) {
            return ['', '', ''];
        }
        [$method, $target] = $parts;
        $query = strstr($target, '?');

        return (
            $query === false
                ? [$method, $target, '']
                : [$method, substr($target, 0, strlen($target) - strlen($query)), substr($query, 1)]
        );
    }

    private static function response(string $status, string $body): string
    {
        return sprintf(
            "HTTP/1.1 %s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n%s",
            $status,
            strlen($body),
            $body,
        );
    }
}
