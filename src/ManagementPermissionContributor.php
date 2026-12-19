<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use VnrLabs\Beehive\PlatformContracts\PermissionContributor;
use VnrLabs\Beehive\PlatformContracts\PermissionDefinitionFactory;

/** @internal */
final readonly class ManagementPermissionContributor implements PermissionContributor
{
    public function __construct(private PermissionDefinitionFactory $factory) {}

    public function permissions(): iterable
    {
        foreach ([
            AccessPermissions::ROLE_READ => 'role_read',
            AccessPermissions::ROLE_CREATE => 'role_create',
            AccessPermissions::ROLE_UPDATE => 'role_update',
            AccessPermissions::ROLE_DELETE => 'role_delete',
            AccessPermissions::ROLE_MANAGE_PERMISSIONS => 'role_manage_permissions',
            AccessPermissions::PERMISSION_READ => 'permission_read',
            AccessPermissions::PERMISSION_DELETE => 'permission_delete',
            AccessPermissions::USER_READ => 'user_read',
            AccessPermissions::USER_MANAGE_ROLES => 'user_manage_roles',
            AccessPermissions::USER_MANAGE_PERMISSIONS => 'user_manage_permissions',
        ] as $key => $label) {
            yield $this->factory->fromAbilityKey($key, 'access-control::permissions.'.$label, 'access-control::permissions.group');
        }

        yield $this->factory->auditRead();
    }
}
