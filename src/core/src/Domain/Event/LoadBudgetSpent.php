<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Event;

use Beffroi\Core\Domain\Author\AuthorInterface;
use Beffroi\Core\Domain\Author\AnUnauthenticatedCaller;
use Beffroi\Core\Domain\Author\AClient;
use DateTimeImmutable;
use Beffroi\Core\Domain\Journal\JournalEntry;
use Beffroi\Core\Domain\Session\RequestContext;
use Beffroi\Core\Domain\Tenant\Tenant;
use function mb_strlen;

/**
 * Carries no secret, no assertion, no token, and nothing of what the request asked for. The journal writes the budget
 * as the reason of the refusal and the route as what it refused, both names this provider gives them (decision 0062).
 */
final class LoadBudgetSpent implements MayConcernAClientInterface, SaysWhyItWasRefusedInterface
{
    public const string NAME = 'load.budget_spent';

    public ?string $clientId {
        get => $this->client;
    }

    /**
     * @param non-empty-string $budget
     * @param string           $route  the name of the route, empty when the request was routed nowhere
     * @param string|null      $client the client the request authenticated as, null for a budget counted on its origin
     */
    public function __construct(
        public readonly DateTimeImmutable $occurredAt,
        public readonly Tenant $tenant,
        public readonly RequestContext $context,
        public readonly string $budget,
        public readonly string $route,
        public readonly ?string $client,
    ) {
    }

    public function name(): string
    {
        return self::NAME;
    }

    /**
     * The client the request authenticated as, when it did, or whoever sent it (decision 0066).
     */
    public function author(): AuthorInterface
    {
        return $this->client === null ? new AnUnauthenticatedCaller() : new AClient($this->client);
    }

    public function refusalReason(): string
    {
        return $this->budget;
    }

    /**
     * A route named past a word of the journal names none, so that the act is still written: an extension of the
     * deployment may route one, and a refusal queued by an earlier release may carry one.
     */
    public function refusedMethod(): ?string
    {
        return $this->route === '' || mb_strlen($this->route) > JournalEntry::WORD_LENGTH ? null : $this->route;
    }
}
