<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

final class AccessPermissions
{
    public const string AUDIT_READ = 'access-control.audit.read';

    public const string ROLE_READ = 'access-control.role.read';

    public const string ROLE_CREATE = 'access-control.role.create';

    public const string ROLE_UPDATE = 'access-control.role.update';

    public const string ROLE_DELETE = 'access-control.role.delete';

    public const string ROLE_MANAGE_PERMISSIONS = 'access-control.role.manage-permissions';

    public const string PERMISSION_READ = 'access-control.permission.read';

    public const string PERMISSION_DELETE = 'access-control.permission.delete';

    public const string USER_READ = 'access-control.user.read';

    public const string USER_MANAGE_ROLES = 'access-control.user.manage-roles';

    public const string USER_MANAGE_PERMISSIONS = 'access-control.user.manage-permissions';
}
