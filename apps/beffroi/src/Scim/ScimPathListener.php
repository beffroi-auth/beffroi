<?php

declare(strict_types=1);

namespace App\Scim;

use App\Plane\Plane;
use function str_ends_with;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Spec/scim.md section 5.1, section 6.12: what the router of a process of the protocol plane is never handed of the
 * paths under the base path of SCIM. While SCIM is off, none of them, so that each answers as a path the provider does
 * not know, whatever its method and its slash, and spends no budget. While it is on, a path that ends with a slash, as
 * no endpoint of RFC 7644 §3.2 does, which the router would send to the path without its slash.
 */
#[AsEventListener(event: KernelEvents::REQUEST, priority: self::PRIORITY)]
final readonly class ScimPathListener
{
    /**
     * Above the RouterListener (32).
     */
    public const int PRIORITY = 33;

    public function __construct(
        private Plane $plane,
        private ?ScimAnswers $answers = null,
    ) {
    }

    /**
     * @throws NotFoundHttpException
     */
    public function __invoke(RequestEvent $event): void
    {
        $path = $event->getRequest()->getPathInfo();
        if (! $event->isMainRequest() || ! ScimRoutes::holds($path) || ! $this->plane->serves(ScimRoutes::USERS)) {
            return;
        }
        if (! $this->answers instanceof ScimAnswers) {
            throw new NotFoundHttpException(ScimEndpoints::OFF);
        }
        if (str_ends_with($path, '/')) {
            throw new NotFoundHttpException(ScimRoutes::NO_ENDPOINT);
        }
    }
}
