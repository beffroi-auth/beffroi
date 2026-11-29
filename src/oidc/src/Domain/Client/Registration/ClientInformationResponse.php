<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client\Registration;

use function array_diff_key;
use function array_filter;
use function array_flip;
use DateTimeImmutable;
use Beffroi\Oidc\Domain\Client\ClientRecord;
use Beffroi\Oidc\Domain\Client\Metadata\MembersOfTheDeployment;
use SensitiveParameter;

/**
 * RFC 7591 §3.2.1, RFC 7592 §3
 */
final readonly class ClientInformationResponse
{
    public const string CONTENT_TYPE = 'application/json';

    public const int REGISTERED = 201;

    public const int INFORMED = 200;

    public const array HEADERS = [
        'Cache-Control' => 'no-cache, no-store',
        'Pragma' => 'no-cache',
    ];

    private const int NEVER = 0;

    /**
     * @param array<string, mixed> $provisioned what the provider takes for the members the client left out, or applies in
     *                                          place of what it sent
     * @param list<string> $absent the members of the record the provider reads as absent
     */
    public function __construct(
        public int $statusCode,
        public ClientRecord $record,
        public string $registrationClientUri,
        #[SensitiveParameter]
        public ?string $secret = null,
        #[SensitiveParameter]
        public ?string $registrationAccessToken = null,
        public array $provisioned = [],
        public array $absent = [],
    ) {
    }

    /**
     * What the provider applies in place of what the client registered comes first, then what the client registered,
     * then what the policy wrote (RFC 7591 §3.2.1), the members of the provider excepted, which a client would send back
     * to replace itself and be refused (RFC 7592 §2.2). A member read as absent (RFC 7591 §5) or sent as null, which is
     * one left out (RFC 7592 §2.2), is not answered as registered.
     *
     * @return array<string, mixed>
     */
    public function parameters(): array
    {
        $parameters = [
            'client_id' => $this->record->clientId,
            'client_id_issued_at' => $this->record->issuedAt->getTimestamp(),
        ];
        if ($this->secret !== null) {
            $parameters['client_secret'] = $this->secret;
            $parameters['client_secret_expires_at'] = $this->record->secretExpiresAt instanceof DateTimeImmutable
                ? $this->record->secretExpiresAt->getTimestamp()
                : self::NEVER;
        }
        if ($this->registrationAccessToken !== null) {
            $parameters['registration_access_token'] = $this->registrationAccessToken;
        }
        $parameters['registration_client_uri'] = $this->registrationClientUri;

        return (
            $parameters
            + MembersOfTheDeployment::without($this->provisioned)
            + array_filter(
                array_diff_key($this->record->metadata, array_flip($this->absent)),
                static fn (mixed $value): bool => $value !== null,
            )
            + MembersOfTheDeployment::without($this->record->assigned)
        );
    }
}
