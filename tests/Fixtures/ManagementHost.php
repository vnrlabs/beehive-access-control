<?php

declare(strict_types=1);

use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use VnrLabs\Beehive\AccessControl\PermissionSync;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

require_once __DIR__.'/NativeHost.php';
require_once __DIR__.'/ChangeFixtures.php';

final class ManagementHost
{
    public static function install(Application $app, bool $uuid = false): AccessHookFixture
    {
        NativeHost::install($app, uuid: $uuid);
        $app->make(PermissionSync::class)->sync();
        AuditFixture::bind($app);
        $hooks = new AccessHookFixture;
        $app->instance(HookDispatcher::class, $hooks);

        return $hooks;
    }

    public static function authenticate(Application $app, array $grants): AccessAccount
    {
        $actor = $app['config']->get('auth.providers.fixture.model') === UuidAccount::class
            ? UuidAccount::query()->create(['id' => '9ccfb56c-e6ba-4bce-96c6-e3a384742aa0'])
            : AccessAccount::query()->create(['id' => 1]);
        $actor->givePermissionTo(Permission::query()->where('guard_name', 'web')->whereIn('name', $grants)->get());
        $app['auth']->guard()->setUser($actor);

        return $actor;
    }
}
