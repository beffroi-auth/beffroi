<?php

declare(strict_types=1);

namespace App\Scim;

use Beffroi\Scim\Application\Request\RequestBody;
use Beffroi\Scim\Domain\Answer\ScimAnswer;
use Beffroi\Scim\Domain\Error\NotServed;
use Beffroi\Scim\Domain\Schema\SchemaInterface;
use Beffroi\Scim\Exception\ScimRefusedException;
use Closure;
use stdClass;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * The SCIM module as the application serves it (spec/scim.md section 5.2): what a request carries handed to the module,
 * and what the module answers written back.
 */
final readonly class ScimEndpoints
{
    public const string OFF = 'This deployment serves no SCIM.';

    public function __construct(
        private RequestBody $body,
        private ScimAnswers $answers,
    ) {
    }

    /**
     * Section 6.1, steps 4 and 5, then the operation, a refusal of either answered with its error. The body is handed
     * over as its stream, which the module reads once its type and its coding are accepted.
     *
     * @param SchemaInterface $base the base schema of the endpoint
     * @param Closure(stdClass): ScimAnswer $operation
     */
    public function write(Request $request, SchemaInterface $base, Closure $operation): Response
    {
        try {
            return $this->answers->response($operation($this->body->read(
                $request->headers->get('Content-Type'),
                $request->headers->get('Content-Encoding'),
                $request->getContent(true),
                $base,
            )));
        } catch (ScimRefusedException $refusal) {
            return $this->answers->response(ScimAnswer::error($refusal->error, $refusal->headers));
        }
    }

    /**
     * Section 8
     */
    public function notServed(): Response
    {
        return $this->answers->response(ScimAnswer::error(NotServed::error()));
    }
}
