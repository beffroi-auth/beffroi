<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client;

/**
 * RFC 6749 §3.1.2, RFC 8252 §7
 *
 * Where a redirection URI sends the browser: a page of the web, or the application of the device that claimed a
 * private-use scheme.
 */
interface RedirectionEndpointInterface
{
    /**
     * RFC 3986 §3.1, lowercased
     */
    public string $scheme { get; }

    /**
     * RFC 3986 §3.2.2, lowercased; null for a URI that names no authority
     */
    public ?string $host { get; }

    /**
     * RFC 6454 §4; null for a URI that has no origin of a scheme, a host and a port
     */
    public ?string $origin { get; }

    /**
     * CSP Level 3 §2.3.1: the source expression a form-action directive names for a form to end at this URI
     */
    public function formActionSource(): string;

    /**
     * OAuth 2.0 Form Post Response Mode §2
     */
    public function receivesAFormPost(): bool;
}
