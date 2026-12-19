<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use Illuminate\Contracts\Auth\Access\Authorizable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use InvalidArgumentException;
use Spatie\Permission\Guard;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use Spatie\Permission\Traits\HasRoles;

/** @internal */
final readonly class AccountTarget
{
    public function __construct(private PermissionEnvironment $environment) {}

    public function fresh(Authenticatable $target, bool $lock = false): Model&Authenticatable
    {
        if (! $target instanceof Model || ! $target instanceof Authorizable || ! $target->exists
            || ! in_array(HasRoles::class, class_uses_recursive($target), true)
            || (! is_int($id = $target->getKey()) && ! is_string($id)) || (string) $id === ''
            || (string) $target->getRawOriginal($target->getKeyName()) !== (string) $id
            || $target->getConnection() !== (new Role)->getConnection()
            || $target->getConnection() !== (new Permission)->getConnection()) {
            throw new InvalidArgumentException('access-control::access.invalid_target');
        }

        $query = $target->newQuery();
        $fresh = ($lock ? $query->lockForUpdate() : $query)->find($id);
        if ($fresh === null) {
            throw new InvalidArgumentException('access-control::access.invalid_target');
        }
        if (Guard::getDefaultName($fresh) !== $this->environment->guard()) {
            throw new InvalidArgumentException('access-control::access.target_guard');
        }

        return $fresh;
    }
}
