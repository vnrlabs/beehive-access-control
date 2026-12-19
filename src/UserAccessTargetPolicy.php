<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;

/** Default target policy for accounts already resolved through the host's model scopes. */
class UserAccessTargetPolicy
{
    public const string READ = 'readUserAccessGrants';

    public const string MANAGE_ROLES = 'manageUserAccessRoles';

    public const string MANAGE_PERMISSIONS = 'manageUserAccessPermissions';

    public function readUserAccessGrants(Authenticatable $actor, Model $target): bool
    {
        return $target->exists;
    }

    public function manageUserAccessRoles(Authenticatable $actor, Model $target): bool
    {
        return $target->exists;
    }

    public function manageUserAccessPermissions(Authenticatable $actor, Model $target): bool
    {
        return $target->exists;
    }
}
