<?php

declare(strict_types=1);

use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\RoleService;
use VnrLabs\Beehive\AccessControl\UserAccessService;
use VnrLabs\Beehive\PlatformContracts\PermissionDefinition;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/Fixtures/ManagementHost.php';
require_once __DIR__.'/CatalogTest.php';

final class ObsoleteGrantTest extends AccessHostTestCase
{
    public function test_only_actual_additions_require_a_current_definition_for_users_and_roles(): void
    {
        $this->inHost(function (Application $app): void {
            $hooks = ManagementHost::install($app);
            ManagementHost::authenticate($app, [
                AccessPermissions::ROLE_MANAGE_PERMISSIONS, AccessPermissions::USER_MANAGE_PERMISSIONS,
                AccessPermissions::USER_MANAGE_ROLES, AccessPermissions::USER_READ,
            ]);
            $target = AccessAccount::query()->create(['id' => 2]);
            $role = Role::create(['name' => 'historical', 'guard_name' => 'web']);
            $old = Permission::create(['name' => 'fixture.item.old', 'guard_name' => 'web']);
            $users = $app->make(UserAccessService::class);
            $roles = $app->make(RoleService::class);
            foreach ([
                fn () => $users->assignPermissions($target, [$old->name]),
                fn () => $users->replacePermissions($target, [$old->name]),
                fn () => $roles->assignPermissions($role->id, [$old->name]),
                fn () => $roles->replacePermissions($role->id, [$old->name]),
            ] as $operation) {
                try {
                    $operation();
                    self::fail('Expected obsolete addition to fail.');
                } catch (InvalidArgumentException $failure) {
                    self::assertSame('access-control::access.permission_obsolete', $failure->getMessage());
                }
            }
            self::assertSame([], $hooks->actions);
            self::assertSame(0, $app['db']->table('fixture_audit')->count());
            self::assertCount(0, $target->permissions()->get());
            self::assertCount(0, $role->permissions()->get());

            $target->givePermissionTo($old);
            $role->givePermissionTo($old);
            $users->replacePermissions($target, [$old->name, AccessPermissions::ROLE_READ]);
            $roles->replacePermissions($role->id, [$old->name, AccessPermissions::ROLE_READ]);
            self::assertCount(2, $role->permissions()->get());
            self::assertCount(2, $users->directPermissions($target));

            $app->instance('fixture.broken', new CatalogFixture([new PermissionDefinition('invalid', 'unqualified')]));
            $app->tag('fixture.broken', 'beehive.permissions');
            try {
                $users->assignPermissions($target, [AccessPermissions::USER_READ]);
                self::fail('A broken catalogue cannot authorize a new direct grant.');
            } catch (InvalidArgumentException $failure) {
                self::assertSame('platform-contracts::exceptions.invalid_permission_definition', $failure->getMessage());
            }

            $users->removePermissions($target, [$old->name]);
            $users->assignRoles($target, [$role->id]);
            self::assertContains($old->name, $users->effectivePermissions($target));
            $roles->replacePermissions($role->id, []);
            self::assertNotContains($old->name, $users->effectivePermissions($target));
        });
    }
}
