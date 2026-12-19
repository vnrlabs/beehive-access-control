<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\RoleService;
use VnrLabs\Beehive\PlatformContracts\AuditEntry;
use VnrLabs\Beehive\PlatformContracts\PermissionContributor;
use VnrLabs\Beehive\PlatformContracts\PermissionDefinition;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/Fixtures/ManagementHost.php';

final class BootstrapAccessTest extends AccessHostTestCase
{
    public function test_trusted_operator_bootstraps_existing_account_and_can_repeat(): void
    {
        $this->inHost(function (Application $app): void {
            NativeHost::install($app);
            $app['config']->set('access-control.administrator_role', 'operations');
            $app->tag(BootstrapDomainContributor::class, 'beehive.permissions');
            $recorder = AuditFixture::bind($app);
            $hooks = new AccessHookFixture;
            $app->instance(HookDispatcher::class, $hooks);
            $actor = AccessAccount::create(['id' => 42]);
            $other = Role::create(['name' => 'administrator', 'guard_name' => 'web']);
            $actor->assignRole($other);
            $unrelated = Permission::create(['name' => 'fixture.item.legacy', 'guard_name' => 'web']);
            $actor->givePermissionTo($unrelated);
            $roles = $app->make(RoleService::class);
            $app['auth']->guard()->setUser($actor);
            try {
                $roles->list();
                self::fail('Expected an account with a conventional role name to be denied.');
            } catch (AuthorizationException) {
                self::assertSame(1, Role::query()->count());
            }

            $audited = [];
            $recorder->observe = static function (AuditEntry $entry) use (&$audited): void {
                $audited[] = [$entry->actor?->type, $entry->actor?->id, $entry->packageName, $entry->effectiveActor];
            };
            $kernel = $app->make(Kernel::class);
            self::assertSame(0, $kernel->call('platform:access:bootstrap', ['--user-id' => '42']));
            $admin = Role::findByName('operations', 'web');
            $target = $actor->fresh();
            self::assertCount(11, $admin->permissions);
            self::assertTrue($target->can(AccessPermissions::AUDIT_READ));
            self::assertEqualsCanonicalizing(['administrator', 'operations'], $target->getRoleNames()->all());
            self::assertTrue($target->hasDirectPermission($unrelated));
            self::assertFalse($target->can('fixture.item.deploy'));
            self::assertTrue(Permission::query()->where('name', 'fixture.item.deploy')->exists());
            self::assertSame(1, AccessAccount::query()->count());
            self::assertSame(array_fill(0, 3, ['cli', 'platform:access:bootstrap', 'vnrlabs/access-control', null]), $audited);
            self::assertSame(['role.created', 'role.permissions-changed', 'user.roles-changed'], $app['db']->table('fixture_audit')->pluck('action')->all());
            self::assertCount(6, $hooks->actions);

            $admin->givePermissionTo($unrelated);
            self::assertSame(0, $kernel->call('platform:access:bootstrap', ['--user-id' => '42']));
            self::assertSame(3, $app['db']->table('fixture_audit')->count());
            self::assertCount(6, $hooks->actions);
            self::assertTrue($admin->fresh()->hasPermissionTo($unrelated));
            $app['auth']->guard()->setUser($target);
            self::assertNotEmpty($roles->list());
            self::assertTrue($target->can(AccessPermissions::USER_MANAGE_PERMISSIONS));
        });
    }

    public function test_bootstrap_adds_the_audit_permission_to_an_existing_administrator_role(): void
    {
        $this->inHost(function (Application $app): void {
            NativeHost::install($app);
            AuditFixture::bind($app);
            $target = AccessAccount::query()->create(['id' => 42]);
            $admin = Role::create(['name' => 'administrator', 'guard_name' => 'web']);
            $unrelated = Permission::create(['name' => 'fixture.item.legacy', 'guard_name' => 'web']);
            $admin->givePermissionTo($unrelated);
            $target->assignRole($admin);
            self::assertFalse($target->can(AccessPermissions::AUDIT_READ));

            $kernel = $app->make(Kernel::class);
            self::assertSame(0, $kernel->call('platform:access:bootstrap', ['--user-id' => '42']));
            self::assertTrue($target->fresh()->can(AccessPermissions::AUDIT_READ));
            self::assertTrue($target->fresh()->can($unrelated->name));
            self::assertSame($admin->id, Role::findByName('administrator', 'web')->id);
            self::assertSame(0, $kernel->call('platform:access:bootstrap', ['--user-id' => '42']));
            self::assertSame(['role.permissions-changed'], $app['db']->table('fixture_audit')->pluck('action')->all());
        });
    }

    public function test_bootstrap_rejects_setup_errors_and_rolls_back_partial_changes_on_audit_failure(): void
    {
        $this->inHost(function (Application $app): void {
            NativeHost::install($app);
            AccessAccount::create(['id' => 42]);
            $kernel = $app->make(Kernel::class);
            foreach (['', '404', '042'] as $invalid) {
                $this->assertBootstrapFails($kernel, $invalid, 'access-control::access.invalid_target');
            }
            $this->assertBootstrapFails($kernel, '42', 'access-control::access.audit_required');
            $recorder = AuditFixture::bind($app);
            $hooks = new AccessHookFixture;
            $app->instance(HookDispatcher::class, $hooks);
            $app['config']->set('access-control.guard', 'bearer');
            $this->assertBootstrapFails($kernel, '42', 'access-control::access.target_guard');
            self::assertSame(0, Permission::query()->count());
            self::assertSame([], $hooks->actions);

            $app['config']->set('access-control.guard', 'web');
            $recorder->observe = static function (AuditEntry $entry) use ($recorder): void {
                $recorder->fail = $entry->subjectType === 'user';
            };
            $this->assertBootstrapFails($kernel, '42', 'fixture audit failure');
            self::assertSame(0, Role::query()->count());
            self::assertSame(0, Permission::query()->count());
            self::assertSame([], AccessAccount::find(42)->getRoleNames()->all());
            self::assertSame(0, $app['db']->table('fixture_audit')->count());
            self::assertSame(array_fill(0, 3, 'access-control.change.before'), array_column($hooks->actions, 0));
        });
    }

    private function assertBootstrapFails(Kernel $kernel, string $id, string $message): void
    {
        try {
            $kernel->call('platform:access:bootstrap', ['--user-id' => $id]);
            self::fail('Expected bootstrap failure.');
        } catch (Exception $failure) {
            self::assertSame($message, $failure->getMessage());
        }
    }
}

final class BootstrapDomainContributor implements PermissionContributor
{
    public function permissions(): iterable
    {
        yield new PermissionDefinition('fixture.item.deploy', 'fixture::permissions.deploy');
    }
}
