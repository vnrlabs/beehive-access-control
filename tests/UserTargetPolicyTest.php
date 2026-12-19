<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\UserAccessService;
use VnrLabs\Beehive\AccessControl\UserAccessTargetPolicy;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/Fixtures/ManagementHost.php';

final class UserTargetPolicyTest extends AccessHostTestCase
{
    public function test_native_account_policy_is_independent_of_the_operation_grant(): void
    {
        $this->inHost(function (Application $app): void {
            $hooks = ManagementHost::install($app);
            $actor = ManagementHost::authenticate($app, [AccessPermissions::USER_READ, AccessPermissions::USER_MANAGE_PERMISSIONS, AccessPermissions::USER_MANAGE_ROLES]);
            $visible = AccessAccount::query()->create(['id' => 2]);
            $hidden = AccessAccount::query()->create(['id' => 3]);
            $role = Role::create(['name' => 'reader', 'guard_name' => 'web']);
            $gate = $app->make(Gate::class);
            $gate->policy(AccessAccount::class, FixtureAccountPolicy::class);
            $service = $app->make(UserAccessService::class);

            foreach (['roles', 'directPermissions', 'effectivePermissions'] as $read) {
                self::assertSame([], $service->$read($visible));
                $this->denied(static fn () => $service->$read($hidden));
            }
            foreach (['assign', 'replace', 'remove'] as $verb) {
                $roles = $verb.'Roles';
                $permissions = $verb.'Permissions';
                $this->denied(static fn () => $service->$roles($hidden, [$role->id]));
                $this->denied(static fn () => $service->$permissions($hidden, [AccessPermissions::ROLE_READ]));
            }
            self::assertSame([], $hooks->actions);
            self::assertSame(0, $app['db']->table('fixture_audit')->count());
            self::assertCount(0, $hidden->roles()->get());
            self::assertCount(0, $hidden->permissions()->get());
            $actor->revokePermissionTo(AccessPermissions::USER_READ);
            $this->denied(static fn () => $service->roles($visible));

            $service->assignRoles($visible, [$role->id]);
            $service->assignPermissions($visible, [AccessPermissions::ROLE_READ]);
            self::assertSame([$role->id], $visible->roles()->pluck('roles.id')->all());
            self::assertTrue($visible->fresh()->can(AccessPermissions::ROLE_READ));
        });
    }

    private function denied(Closure $operation): void
    {
        try {
            $operation();
            self::fail('Expected a target or operation denial.');
        } catch (AuthorizationException $failure) {
            self::assertInstanceOf(AuthorizationException::class, $failure);
        }
    }
}

final class FixtureAccountPolicy extends UserAccessTargetPolicy
{
    public function readUserAccessGrants(Authenticatable $actor, Model $target): bool
    {
        return $target->getKey() === 2;
    }

    public function manageUserAccessRoles(Authenticatable $actor, Model $target): bool
    {
        return $this->readUserAccessGrants($actor, $target);
    }

    public function manageUserAccessPermissions(Authenticatable $actor, Model $target): bool
    {
        return $this->readUserAccessGrants($actor, $target);
    }
}
