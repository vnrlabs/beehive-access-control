<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl\Changes;

use Closure;

/** @internal */
final readonly class ChangePlan
{
    /** @param Closure(): ChangeResult $write */
    public function __construct(
        public string $operation,
        public string $auditAction,
        public string $subjectType,
        public ?string $subjectId,
        public array $before,
        public array $proposed,
        public Closure $write,
    ) {}
}
