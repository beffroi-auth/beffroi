<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Event;

use Beffroi\Core\Domain\Author\AnUnauthenticatedCaller;
use Beffroi\Core\Domain\Author\AuthorInterface;
use DateTimeImmutable;
use Beffroi\Core\Domain\Event\SaysWhyItWasRefusedInterface;
use Beffroi\Core\Domain\Session\RequestContext;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Oidc\Exception\InvalidArgumentException;
use function is_string;

/**
 * The "request_uri" itself is never carried: an audit trail must not let its reader replay it. The journal names the
 * client that presented the reference, when the tenant holds it (decision 0062).
 */
final class PushedRequestRefused implements MayConcernAClientInterface, SaysWhyItWasRefusedInterface
{
    public const string NAME = 'pushed_request.refused';

    /**
     * Written to the queue with the clients a refusal names once they are the tenant's: a refusal an earlier release
     * queued carries the "client_id" as the request sent it, and the client of a reference of another tenant.
     */
    private const string HELD_CLIENTS = 'heldClients';

    public ?string $clientId {
        get => $this->presentedBy;
    }

    /**
     * @param string|null $presentedBy the client the request named, when the tenant holds it: an identifier anybody may present names no client otherwise (decision 0062)
     * @param string|null $pushedBy    the client that pushed the reference, when the reference is one of the tenant's
     */
    public function __construct(
        public readonly DateTimeImmutable $occurredAt,
        public readonly Tenant $tenant,
        public readonly PushedRequestRefusalReason $reason,
        public readonly ?string $presentedBy,
        public readonly ?string $pushedBy,
        public readonly RequestContext $context,
    ) {
    }

    public function name(): string
    {
        return self::NAME;
    }

    public function author(): AuthorInterface
    {
        return new AnUnauthenticatedCaller();
    }

    public function refusalReason(): string
    {
        return $this->reason->value;
    }

    public function refusedMethod(): ?string
    {
        return null;
    }

    /**
     * @return array<string, mixed>
     */
    public function __serialize(): array
    {
        return [
            'occurredAt' => $this->occurredAt,
            'tenant' => $this->tenant,
            'reason' => $this->reason,
            'presentedBy' => $this->presentedBy,
            'pushedBy' => $this->pushedBy,
            'context' => $this->context,
            self::HELD_CLIENTS => true,
        ];
    }

    /**
     * A refusal queued without the clients the tenant holds reads back naming none.
     *
     * @param array<array-key, mixed> $data
     *
     * @throws InvalidArgumentException when the queue holds no refusal of a pushed request
     */
    public function __unserialize(array $data): void
    {
        $occurredAt = $data['occurredAt'] ?? null;
        $tenant = $data['tenant'] ?? null;
        $reason = $data['reason'] ?? null;
        $context = $data['context'] ?? null;
        if (
            ! $occurredAt instanceof DateTimeImmutable
            || ! $tenant instanceof Tenant
            || ! $reason instanceof PushedRequestRefusalReason
            || ! $context instanceof RequestContext
        ) {
            throw new InvalidArgumentException('A refused pushed request reads back with its moment, its tenant, its reason and its provenance.');
        }
        $held = ($data[self::HELD_CLIENTS] ?? null) === true;
        $this->occurredAt = $occurredAt;
        $this->tenant = $tenant;
        $this->reason = $reason;
        $this->presentedBy = $held ? self::client($data, 'presentedBy') : null;
        $this->pushedBy = $held ? self::client($data, 'pushedBy') : null;
        $this->context = $context;
    }

    /**
     * @param array<array-key, mixed> $data
     */
    private static function client(array $data, string $name): ?string
    {
        $client = $data[$name] ?? null;

        return is_string($client) ? $client : null;
    }
}
