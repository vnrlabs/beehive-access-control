<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use Spatie\Permission\Models\Role;

final readonly class RoleData
{
    public function __construct(public int $id, public string $name, public string $guard) {}

    /** @internal */
    public static function fromRole(Role $role): self
    {
        return new self((int) $role->getKey(), $role->name, $role->guard_name);
    }
}
