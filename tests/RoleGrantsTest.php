<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\RoleService;
use VnrLabs\Beehive\PlatformContracts\PermissionDefinition;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/CatalogTest.php';
require_once __DIR__.'/Fixtures/ManagementHost.php';

final class RoleGrantsTest extends AccessHostTestCase
{
    public function test_role_permissions_delegate_existing_grants_and_audit_only_changes(): void
    {
        $this->inHost(function (Application $app): void {
            $hooks = ManagementHost::install($app);
            $actor = ManagementHost::authenticate($app, [AccessPermissions::ROLE_READ, AccessPermissions::ROLE_MANAGE_PERMISSIONS]);
            $role = Role::create(['name' => 'member', 'guard_name' => 'web']);
            $member = AccessAccount::create(['id' => 2]);
            $member->assignRole($role);
            $service = $app->make(RoleService::class);
            $read = Permission::create(['name' => 'fixture.item.read', 'guard_name' => 'web']);
            $edit = Permission::create(['name' => 'fixture.item.edit', 'guard_name' => 'web']);
            $app->instance('fixture.grants', new CatalogFixture([
                new PermissionDefinition($read->name, 'fixture::permissions.read', packageName: 'example/fixture'),
                new PermissionDefinition($edit->name, 'fixture::permissions.edit', packageName: 'example/fixture'),
            ]));
            $app->tag('fixture.grants', 'beehive.permissions');
            Permission::create(['name' => 'fixture.item.foreign', 'guard_name' => 'bearer']);
            $member->givePermissionTo($edit);

            self::assertFalse($actor->can($read->name));
            self::assertSame([], $service->permissions($role->id));
            $service->assignPermissions($role->id, [$read->name, $read->name]);
            $service->assignPermissions($role->id, [$read->name]);
            self::assertTrue($member->fresh()->can($read->name));
            self::assertSame([$read->name], $service->permissions($role->id));
            foreach (['missing', 'fixture.item.foreign', 3] as $invalid) {
                try {
                    $service->replacePermissions($role->id, [$edit->name, $invalid]);
                    self::fail('Expected invalid permission set.');
                } catch (InvalidArgumentException $failure) {
                    self::assertSame('access-control::access.permission_not_found', $failure->getMessage());
                }
            }
            self::assertSame([$read->name], $service->permissions($role->id));
            $service->removePermissions($role->id, [$read->name]);
            self::assertFalse($member->fresh()->can($read->name));
            $service->replacePermissions($role->id, [$read->name, $edit->name]);
            self::assertSame([$edit->name, $read->name], $service->permissions($role->id));
            $service->replacePermissions($role->id, []);
            self::assertSame([], $service->permissions($role->id));
            self::assertTrue($member->fresh()->can($edit->name));
            self::assertFalse(Permission::query()->where('name', 'missing')->exists());
            self::assertSame(
                ['role.permissions-changed', 'role.permissions-changed', 'role.permissions-changed', 'role.permissions-changed'],
                $app['db']->table('fixture_audit')->pluck('action')->all(),
            );
            self::assertCount(8, $hooks->actions);
            self::assertSame(['permissions' => [$read->name]], $hooks->actions[1][1]['new']);
        });
    }

    public function test_role_permission_reads_and_changes_require_their_own_gate(): void
    {
        $this->inHost(function (Application $app): void {
            $hooks = ManagementHost::install($app);
            ManagementHost::authenticate($app, []);
            $service = $app->make(RoleService::class);
            foreach ([fn () => $service->permissions(1), fn () => $service->assignPermissions(1, ['fixture.item.read'])] as $operation) {
                try {
                    $operation();
                    self::fail('Expected default denial.');
                } catch (AuthorizationException) {
                    self::assertSame(0, $app['db']->table('fixture_audit')->count());
                }
            }
            self::assertSame([], $hooks->actions);
        });
    }
}
