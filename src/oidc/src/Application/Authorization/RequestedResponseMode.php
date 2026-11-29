<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Authorization;

use function array_find;
use Beffroi\Oidc\Application\Request\RequestParameters;
use Beffroi\Oidc\Domain\Authorization\ResponseModeNames;
use Beffroi\Oidc\Domain\Client\RedirectUri;
use Beffroi\Oidc\Exception\InvalidRequestException;
use Beffroi\Oidc\Exception\UnsupportedResponseModeException;
use function is_string;
use Beffroi\Oidc\Port\ServedResponseModesInterface;

/**
 * OAuth 2.0 Multiple Response Type Encoding Practices §2.1, OAuth 2.0 Form Post Response Mode §2
 */
final readonly class RequestedResponseMode
{
    public function __construct(
        private ServedResponseModesInterface $responseModes,
    ) {
    }

    /**
     * An unserved mode falls back to the first wired one that reaches the redirect URI, which delivers the second
     * stage's refusal; so does a mode that posts a form where none is received.
     *
     * @param array<string, mixed> $parameters
     *
     * @throws InvalidRequestException never redirectable, when no wired mode reaches the redirect URI
     */
    public function of(array $parameters, RedirectUri $redirectUri): string
    {
        $requested = $parameters['response_mode'] ?? null;
        $mode = is_string($requested) ? $this->named($requested) : $this->named(ResponseModeNames::DEFAULT);
        if ($mode !== null && $this->reaches($mode, $redirectUri)) {
            return $mode;
        }

        $reaching = array_find(
            $this->responseModes->servedResponseModes(),
            fn (string $served): bool => $this->reaches($served, $redirectUri),
        );
        if ($reaching === null) {
            throw new InvalidRequestException('No response mode this provider serves reaches the redirect URI: each posts a form, which it does not receive (OAuth 2.0 Form Post Response Mode section 2, RFC 8252 section 7.1).');
        }

        return $reaching;
    }

    /**
     * @throws InvalidRequestException
     * @throws UnsupportedResponseModeException
     */
    public function assertItIsTheOneDelivered(RequestParameters $request, string $delivered, RedirectUri $redirectUri): void
    {
        $requested = $request->optional('response_mode');
        if ($requested === null) {
            return;
        }
        $mode = $this->named($requested);
        if ($mode !== null && ! $this->reaches($mode, $redirectUri)) {
            throw new InvalidRequestException(
                'The requested response mode posts a form, which the redirect URI does not receive (OAuth 2.0 Form Post Response Mode section 2, RFC 8252 section 7.1).',
                true,
            );
        }
        if ($mode !== $delivered) {
            throw new UnsupportedResponseModeException('The requested response mode is not supported.');
        }
    }

    private function named(string $requested): ?string
    {
        return $this->responseModes->responseModeNamed($requested);
    }

    private function reaches(string $mode, RedirectUri $redirectUri): bool
    {
        return ! $this->responseModes->postsAForm($mode) || $redirectUri->receivesAFormPost();
    }
}
