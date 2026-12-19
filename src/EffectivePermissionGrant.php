<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

final readonly class EffectivePermissionGrant
{
    /** @param list<RoleData> $roles */
    public function __construct(public string $key, public bool $direct, public array $roles) {}
}
