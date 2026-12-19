<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use Illuminate\Database\Eloquent\Builder;
use InvalidArgumentException;
use Spatie\Permission\Models\Role;

/** @internal */
final readonly class RoleStore
{
    public function __construct(private PermissionEnvironment $environment) {}

    /** @return Builder<Role> */
    public function query(): Builder
    {
        return Role::query()->where('guard_name', $this->environment->guard());
    }

    public function find(int $id, bool $lock = false): Role
    {
        $query = $this->query();

        return ($lock ? $query->lockForUpdate() : $query)->find($id)
            ?? throw new InvalidArgumentException('access-control::access.role_not_found');
    }

    public static function name(string $name): string
    {
        $name = trim($name);
        if ($name === '' || mb_strlen($name) > 255 || preg_match('/[[:cntrl:]]/', $name)) {
            throw new InvalidArgumentException('access-control::access.invalid_role_name');
        }

        return $name;
    }
}
