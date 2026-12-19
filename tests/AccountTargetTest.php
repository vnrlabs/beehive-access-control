<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Auth\GenericUser;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\UserAccessService;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/Fixtures/NativeHost.php';

final class AccountTargetTest extends AccessHostTestCase
{
    public function test_reads_authorize_the_actor_and_resolve_fresh_uuid_target_roles(): void
    {
        $this->inHost(function (Application $app): void {
            NativeHost::install($app, uuid: true);
            $actor = UuidAccount::query()->create(['id' => '1e64fd0a-d6a5-4a99-b449-6b1e8bcaae70']);
            $target = UuidAccount::query()->create(['id' => '3a6c8708-83bd-419d-b3a6-716a6c176cc9']);
            $read = Permission::create(['name' => AccessPermissions::USER_READ, 'guard_name' => 'web']);
            $target->givePermissionTo($read);
            $service = $app->make(UserAccessService::class);
            $app['auth']->guard()->setUser($actor);
            try {
                $service->roles($target);
                self::fail('Expected the acting account to be denied.');
            } catch (AuthorizationException) {
                self::assertTrue($target->can(AccessPermissions::USER_READ));
            }

            $actor->givePermissionTo($read);
            self::assertSame([], $service->roles($target));
            $target->load('roles');
            $role = Role::create(['name' => 'reader', 'guard_name' => 'web']);
            $target->fresh()->assignRole($role);
            $result = $service->roles($target);
            self::assertSame('reader', $result[0]->name);
            self::assertSame($role->getKey(), $result[0]->id);
        });
    }

    public function test_unsaved_missing_and_incompatible_models_are_rejected(): void
    {
        $this->inHost(function (Application $app): void {
            NativeHost::install($app);
            $actor = AccessAccount::query()->create(['id' => 1]);
            $actor->givePermissionTo(Permission::create(['name' => AccessPermissions::USER_READ, 'guard_name' => 'web']));
            $app['auth']->guard()->setUser($actor);
            $removed = AccessAccount::query()->create(['id' => 2]);
            $removed->fresh()->delete();
            $wrong = WrongGuardAccount::query()->create(['id' => 3]);

            $scoped = ScopedAccessAccount::withoutGlobalScopes()->findOrFail(3);
            $altered = AccessAccount::query()->findOrFail(1);
            $altered->id = 3;

            foreach ([new AccessAccount, new GenericUser(['id' => 1]), $removed, $wrong, $scoped, $altered] as $index => $target) {
                try {
                    $app->make(UserAccessService::class)->roles($target);
                    self::fail('Expected target validation failure.');
                } catch (InvalidArgumentException $failure) {
                    self::assertSame($index === 3 ? 'access-control::access.target_guard' : 'access-control::access.invalid_target', $failure->getMessage());
                }
            }
        });
    }
}

final class WrongGuardAccount extends AccessAccount
{
    public function guardName(): string
    {
        return 'alternate';
    }
}

final class ScopedAccessAccount extends AccessAccount
{
    protected static function booted(): void
    {
        self::addGlobalScope('fixture-scope', static fn ($query) => $query->where('id', '<', 3));
    }
}
