<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl\Changes;

/** @internal */
final readonly class ChangeResult
{
    public function __construct(public string $subjectId, public array $snapshot, public mixed $value = null) {}
}
