<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client;

use Beffroi\Oidc\Exception\InvalidArgumentException;
use function in_array;
use Stringable;

/**
 * RFC 6749 §3.1.2, RFC 8252 §7
 *
 * A URI of the web is held to the rules of every URI of a client; another scheme is read as a private-use one.
 */
final readonly class RedirectUri implements Stringable
{
    public string $value;

    /**
     * RFC 6454 §4; null for a private-use scheme, whose URI has no origin of a scheme, a host and a port
     */
    public ?string $origin;

    /**
     * RFC 3986 §3.2.2, lowercased; null for a private-use scheme, which names no authority (RFC 8252 §7.1)
     */
    public ?string $host;

    private RedirectionEndpointInterface $uri;

    /**
     * RFC 8252 §7.3: the two IP literals, never a name
     */
    private const array LOOPBACK_HOSTS = ['127.0.0.1', '[::1]'];

    /**
     * @throws InvalidArgumentException
     */
    public function __construct(string $value)
    {
        $this->uri = PrivateUseUri::isOutsideTheWeb($value) ? new PrivateUseUri($value) : new ClientUri($value);
        $this->value = $value;
        $this->origin = $this->uri->origin;
        $this->host = $this->uri->host;
    }

    /**
     * RFC 7591 §5
     */
    public function sharesTheHostOf(ClientUri $uri): bool
    {
        return $this->uri->scheme === $uri->scheme && $this->uri->host === $uri->host;
    }

    /**
     * RFC 8252 §7.3
     *
     * Plain HTTP only: a client that registered HTTPS controls its host and is held to its port.
     */
    public function isLoopback(): bool
    {
        return $this->uri->scheme === 'http' && in_array($this->uri->host, self::LOOPBACK_HOSTS, true);
    }

    /**
     * RFC 8252 §8.6
     *
     * A claimed HTTPS scheme reaches whoever holds the host; any program of the device can listen on the loopback interface.
     */
    public function provesItsRecipient(): bool
    {
        return $this->uri->scheme === 'https';
    }

    /**
     * RFC 8252 §7.1
     */
    public function isOfAPrivateUseScheme(): bool
    {
        return PrivateUseUri::isOutsideTheWeb($this->value);
    }

    /**
     * OIDC Registration §2
     */
    public function isLoopbackOrLocalhost(): bool
    {
        return $this->isLoopback() || $this->uri->scheme === 'http' && $this->uri->host === 'localhost';
    }

    /**
     * RFC 8252 §8.3
     */
    public function isPlainHttpOnAName(): bool
    {
        return $this->uri->scheme === 'http' && ! $this->isLoopback();
    }

    /**
     * RFC 8252 §7.3
     */
    public function matchesOnAnyPort(string $requested): bool
    {
        if (! $this->isLoopback()) {
            return false;
        }
        try {
            return new ClientUri($this->value)->sameExceptThePort(new ClientUri($requested));
        } catch (InvalidArgumentException) {
            return false;
        }
    }

    /**
     * RFC 6749 §3.1.2.3
     */
    public function matches(string $requested): bool
    {
        return $this->value === $requested;
    }

    public function equals(self $other): bool
    {
        return $this->value === $other->value;
    }

    /**
     * CSP Level 3 §2.3.1
     */
    public function formActionSource(): string
    {
        return $this->uri->formActionSource();
    }

    /**
     * OAuth 2.0 Form Post Response Mode §2
     */
    public function receivesAFormPost(): bool
    {
        return $this->uri->receivesAFormPost();
    }

    /**
     * @param non-empty-array<string, string> $parameters
     */
    public function withParameters(array $parameters): string
    {
        return QueryParameters::appendedTo($this->value, $parameters);
    }

    public function __toString(): string
    {
        return $this->value;
    }
}
