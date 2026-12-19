<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\UserAccessService;
use VnrLabs\Beehive\AccessControl\UserAccessTargetPolicy;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/Fixtures/ManagementHost.php';

final class EffectivePermissionGrantsTest extends AccessHostTestCase
{
    public function test_grants_include_every_source_and_use_bounded_common_guard_queries(): void
    {
        $this->inHost(function (Application $app): void {
            ManagementHost::install($app);
            ManagementHost::authenticate($app, [AccessPermissions::USER_READ]);
            $target = AccessAccount::query()->create(['id' => 2]);
            $shared = Permission::create(['name' => 'fixture.item.old', 'guard_name' => 'web']);
            $direct = Permission::findByName(AccessPermissions::USER_READ, 'web');
            $inherited = Permission::findByName(AccessPermissions::ROLE_READ, 'web');
            $foreign = Permission::create(['name' => 'fixture.item.foreign', 'guard_name' => 'bearer']);
            $alpha = Role::create(['name' => 'alpha', 'guard_name' => 'web']);
            $beta = Role::create(['name' => 'beta', 'guard_name' => 'web']);
            $wrongGuard = Role::create(['name' => 'foreign', 'guard_name' => 'bearer']);
            $alpha->givePermissionTo($shared, $inherited);
            $beta->givePermissionTo($shared);
            $target->assignRole($beta, $alpha)->givePermissionTo($shared, $direct);
            $target->permissions()->attach($foreign);
            $target->roles()->attach($wrongGuard);

            $service = $app->make(UserAccessService::class);
            $loaded = $service->effectivePermissionGrants($target);
            self::assertSame([AccessPermissions::ROLE_READ, AccessPermissions::USER_READ, $shared->name], array_column($loaded, 'key'));
            self::assertSame([false, true, true], array_column($loaded, 'direct'));
            self::assertSame(['alpha'], array_column($loaded[0]->roles, 'name'));
            self::assertSame([], $loaded[1]->roles);
            self::assertSame(['alpha', 'beta'], array_column($loaded[2]->roles, 'name'));
            self::assertSame(array_column($loaded, 'key'), $service->effectivePermissions($target));
            self::assertSame([], $service->effectivePermissionGrants(AccessAccount::create(['id' => 3])));

            $db = $app['db']->connection();
            $db->enableQueryLog();
            $db->flushQueryLog();
            $service->effectivePermissionGrants($target);
            $queries = count($db->getQueryLog());
            self::assertLessThanOrEqual(6, $queries);
            for ($i = 0; $i < 8; $i++) {
                $extra = Role::create(['name' => 'extra-'.$i, 'guard_name' => 'web']);
                $extra->givePermissionTo($inherited);
                $target->assignRole($extra);
            }
            $service->effectivePermissionGrants($target);
            $db->flushQueryLog();
            $service->effectivePermissionGrants($target);
            self::assertSame($queries, count($db->getQueryLog()));
            $db->disableQueryLog();

            $target->removeRole($alpha)->revokePermissionTo($shared);
            $remaining = collect($service->effectivePermissionGrants($target))->keyBy('key')[$shared->name];
            self::assertFalse($remaining->direct);
            self::assertSame(['beta'], array_column($remaining->roles, 'name'));
        });
    }

    public function test_provenance_denies_missing_operation_grant_or_target_access(): void
    {
        $this->inHost(function (Application $app): void {
            ManagementHost::install($app);
            $actor = ManagementHost::authenticate($app, []);
            $target = AccessAccount::create(['id' => 2]);
            $service = $app->make(UserAccessService::class);
            try {
                $service->effectivePermissionGrants($target);
                self::fail('Expected missing operation grant to deny.');
            } catch (AuthorizationException) {
                $actor->givePermissionTo(AccessPermissions::USER_READ);
            }

            self::assertSame([], $service->effectivePermissionGrants($target));
            $app->make(Gate::class)->define(UserAccessTargetPolicy::READ, static fn (AccessAccount $actor, AccessAccount $account): bool => false);
            $this->expectException(AuthorizationException::class);
            $service->effectivePermissionGrants($target);
        });
    }
}
