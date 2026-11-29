<?php

declare(strict_types=1);

namespace Beffroi\Tui\SignIn;

use Amp\Socket\ServerSocketFactory;
use Beffroi\Tui\Key\SigningKey;
use Beffroi\Tui\Profile\Profile;
use Beffroi\Tui\Protocol\AuthorizationRequest;
use Beffroi\Tui\Protocol\DpopProofs;
use Beffroi\Tui\Protocol\PrivateKeyJwt;
use Beffroi\Tui\Protocol\ProtocolException;
use Beffroi\Tui\Protocol\ProviderEndpoint;
use Beffroi\Tui\Protocol\PushedAuthorization;
use Beffroi\Tui\Provider\ProviderMetadataReader;
use Beffroi\Tui\Provider\UnsuitableProviderException;
use Psr\Clock\ClockInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Throwable;

/**
 * An administrator signs in through the provider of the instance (decision 0038): the authorization code flow
 * of a confidential client held to FAPI 2.0 Security Profile §5.3.3, from the browser of this machine back to
 * its loopback interface.
 *
 * Starting it reads the metadata, draws the key the tokens of this run will be bound to, binds the loopback
 * interface at a port the system hands it, pushes the request with the redirect URI of that address and that port,
 * and opens the browser on the URL it ends in. What follows is `PendingSignIn`'s.
 */
final readonly class SignIn
{
    /**
     * @param string $page the HTML the browser is answered once it brought the response back
     */
    public function __construct(
        private ProviderMetadataReader $metadata,
        private HttpClientInterface $http,
        private ClockInterface $clock,
        private BrowserInterface $browser,
        private ServerSocketFactory $sockets,
        private string $page,
    ) {
    }

    /**
     * @throws UnsuitableProviderException when the provider does not announce what this sign-in is held to
     * @throws CannotListenException when a redirect URI of the client is not of the loopback interface, or none can be listened on
     * @throws ProtocolException when the provider refuses the pushed request
     */
    public function start(Profile $profile, string $locale): PendingSignIn
    {
        $provider = $this->metadata->read($profile->issuer);
        $proofs = new DpopProofs(SigningKey::generate(), $this->clock);
        $endpoint = new ProviderEndpoint($this->http, new PrivateKeyJwt($profile->clientId, $profile->clientKey, $provider->issuer, $this->clock), $proofs);
        $listener = LoopbackListener::on($profile->redirectUris, $this->page, $this->sockets);

        try {
            $request = AuthorizationRequest::draw($profile->clientId, $listener->redirectUri, $locale, $profile->administration);
            $authorizationUrl = new PushedAuthorization($endpoint, $provider)->push($request);
            $this->browser->open($authorizationUrl);
        } catch (Throwable $exception) {
            $listener->close();

            throw $exception;
        }

        return new PendingSignIn($authorizationUrl, $listener, $request, $profile, $provider, $endpoint, $proofs, $this->http, $this->clock);
    }
}
