<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\UserAccessService;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/Fixtures/ManagementHost.php';

final class UserRolesTest extends AccessHostTestCase
{
    public function test_user_role_operations_preserve_direct_and_overlapping_grants(): void
    {
        $this->inHost(function (Application $app): void {
            $hooks = ManagementHost::install($app);
            $actor = ManagementHost::authenticate($app, [AccessPermissions::USER_READ, AccessPermissions::USER_MANAGE_ROLES]);
            $first = Role::create(['name' => 'editor', 'guard_name' => 'web']);
            $second = Role::create(['name' => 'reviewer', 'guard_name' => 'web']);
            $foreign = Role::create(['name' => 'foreign', 'guard_name' => 'bearer']);
            $permission = Permission::create(['name' => 'fixture.item.edit', 'guard_name' => 'web']);
            $first->givePermissionTo($permission);
            $second->givePermissionTo($permission);
            $service = $app->make(UserAccessService::class);

            self::assertFalse($actor->can($permission->name));
            self::assertSame([], $service->roles($actor));
            $service->assignRoles($actor, [$second->id, $first->id, $first->id]);
            self::assertTrue($actor->can($permission->name));
            self::assertSame(['editor', 'reviewer'], array_column($service->roles($actor), 'name'));
            $service->assignRoles($actor, [$second->id]);
            foreach ([[$foreign->id, $first->id], [$first->id, 999], ['1']] as $invalid) {
                try {
                    $service->replaceRoles($actor, $invalid);
                    self::fail('Expected invalid role set.');
                } catch (InvalidArgumentException $failure) {
                    self::assertSame('access-control::access.role_not_found', $failure->getMessage());
                }
            }
            try {
                $service->replaceRoles(new AccessAccount, [$first->id]);
                self::fail('Expected an invalid account.');
            } catch (InvalidArgumentException $failure) {
                self::assertSame('access-control::access.invalid_target', $failure->getMessage());
            }

            $service->removeRoles($actor, [$first->id]);
            self::assertTrue($actor->can($permission->name));
            self::assertSame(['reviewer'], $actor->getRoleNames()->all());
            $service->replaceRoles($actor, []);
            self::assertSame([], $actor->getRoleNames()->all());
            self::assertFalse($actor->can($permission->name));
            self::assertTrue($actor->hasDirectPermission(AccessPermissions::USER_MANAGE_ROLES));
            self::assertSame(['user.roles-changed', 'user.roles-changed', 'user.roles-changed'], $app['db']->table('fixture_audit')->pluck('action')->all());
            self::assertCount(6, $hooks->actions);
            self::assertSame(['roles' => [$first->id, $second->id]], $hooks->actions[1][1]['new']);
        });
    }

    public function test_user_role_operations_authorize_actor_before_validating_target(): void
    {
        $this->inHost(function (Application $app): void {
            $hooks = ManagementHost::install($app);
            $actor = ManagementHost::authenticate($app, []);
            $role = Role::create(['name' => 'member', 'guard_name' => 'web']);
            $service = $app->make(UserAccessService::class);
            foreach ([fn () => $service->roles($actor), fn () => $service->assignRoles($actor, [$role->id])] as $operation) {
                try {
                    $operation();
                    self::fail('Expected default denial.');
                } catch (AuthorizationException) {
                    self::assertSame([], $actor->fresh()->getRoleNames()->all());
                }
            }
            self::assertSame(0, $app['db']->table('fixture_audit')->count());
            self::assertSame([], $hooks->actions);
        });
    }
}
