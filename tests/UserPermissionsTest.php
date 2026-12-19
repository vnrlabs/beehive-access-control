<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\UserAccessService;
use VnrLabs\Beehive\PlatformContracts\PermissionDefinition;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/CatalogTest.php';
require_once __DIR__.'/Fixtures/ManagementHost.php';

final class UserPermissionsTest extends AccessHostTestCase
{
    public function test_direct_permissions_change_independently_of_role_grants_and_resource_policies(): void
    {
        $this->inHost(function (Application $app): void {
            $hooks = ManagementHost::install($app, uuid: true);
            $actor = ManagementHost::authenticate($app, [AccessPermissions::USER_READ, AccessPermissions::USER_MANAGE_PERMISSIONS]);
            $target = UuidAccount::create(['id' => 'b056b25f-cc55-4883-884a-d9aa78798fa4']);
            $role = Role::create(['name' => 'editor', 'guard_name' => 'web']);
            $read = Permission::create(['name' => 'fixture.item.read', 'guard_name' => 'web']);
            $edit = Permission::create(['name' => 'fixture.item.edit', 'guard_name' => 'web']);
            $app->instance('fixture.grants', new CatalogFixture([
                new PermissionDefinition($read->name, 'fixture::permissions.read', packageName: 'example/fixture'),
                new PermissionDefinition($edit->name, 'fixture::permissions.edit', packageName: 'example/fixture'),
            ]));
            $app->tag('fixture.grants', 'beehive.permissions');
            Permission::create(['name' => 'fixture.item.foreign', 'guard_name' => 'bearer']);
            $role->givePermissionTo($read);
            $target->assignRole($role);
            $service = $app->make(UserAccessService::class);

            self::assertFalse($actor->can($edit->name));
            self::assertSame([], $service->directPermissions($target));
            self::assertSame([$read->name], $service->effectivePermissions($target));
            $service->assignPermissions($target, [$read->name, $edit->name]);
            $service->assignPermissions($target, [$edit->name]);
            self::assertSame([$edit->name, $read->name], $service->effectivePermissions($target));
            self::assertTrue($target->can($edit->name));
            $app->make(Gate::class)->define('edit-resource', static fn (AccessAccount $user, string $owner): bool => $user->can('fixture.item.edit') && $owner === $user->id);
            self::assertFalse($target->can('edit-resource', $actor->id));
            self::assertTrue($target->can('edit-resource', $target->id));

            foreach (['missing', 'fixture.item.foreign'] as $invalid) {
                try {
                    $service->replacePermissions($target, [$read->name, $invalid]);
                    self::fail('Expected invalid direct grant set.');
                } catch (InvalidArgumentException $failure) {
                    self::assertSame('access-control::access.permission_not_found', $failure->getMessage());
                }
            }
            self::assertSame([$edit->name, $read->name], $service->directPermissions($target));
            $service->removePermissions($target, [$read->name]);
            self::assertTrue($target->can($read->name));
            $service->replacePermissions($target, []);
            self::assertFalse($target->can($edit->name));
            self::assertSame([], $service->directPermissions($target));
            self::assertSame([$read->name], $service->effectivePermissions($target));
            self::assertSame(['editor'], $target->getRoleNames()->all());
            self::assertFalse(Permission::query()->where('name', 'missing')->exists());
            self::assertSame(['user.permissions-changed', 'user.permissions-changed', 'user.permissions-changed'], $app['db']->table('fixture_audit')->pluck('action')->all());
            self::assertCount(6, $hooks->actions);
            self::assertSame($target->id, $hooks->actions[1][1]['subjectId']);
        });
    }

    public function test_permission_projection_and_mutation_deny_unauthorized_actors(): void
    {
        $this->inHost(function (Application $app): void {
            $hooks = ManagementHost::install($app);
            $actor = ManagementHost::authenticate($app, []);
            $service = $app->make(UserAccessService::class);
            foreach ([
                fn () => $service->directPermissions($actor),
                fn () => $service->effectivePermissions($actor),
                fn () => $service->assignPermissions($actor, [AccessPermissions::USER_MANAGE_PERMISSIONS]),
            ] as $operation) {
                try {
                    $operation();
                    self::fail('Expected default denial.');
                } catch (AuthorizationException) {
                    self::assertSame([], $actor->fresh()->getDirectPermissions()->all());
                }
            }
            self::assertSame(0, $app['db']->table('fixture_audit')->count());
            self::assertSame([], $hooks->actions);
        });
    }
}
