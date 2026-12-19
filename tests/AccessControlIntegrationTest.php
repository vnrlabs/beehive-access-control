<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\PermissionService;
use VnrLabs\Beehive\AccessControl\RoleService;
use VnrLabs\Beehive\AccessControl\UserAccessService;
use VnrLabs\Beehive\PlatformContracts\PermissionDefinition;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/CatalogTest.php';
require_once __DIR__.'/Fixtures/ManagementHost.php';

final class AccessControlIntegrationTest extends AccessHostTestCase
{
    public function test_clean_host_syncs_bootstraps_delegates_and_retires_an_obsolete_grant(): void
    {
        $this->inHost(function (Application $app): void {
            NativeHost::install($app);
            $admin = AccessAccount::create(['id' => 42]);
            $member = AccessAccount::create(['id' => 43]);
            $old = Permission::create(['name' => 'fixture.document.archive', 'guard_name' => 'web']);
            $app->instance('fixture.grants', new CatalogFixture([new PermissionDefinition($old->name, 'fixture::permissions.archive', packageName: 'example/fixture')]));
            $app->tag('fixture.grants', 'beehive.permissions');
            $audit = AuditFixture::bind($app);
            $kernel = $app->make(Kernel::class);
            self::assertSame(0, $kernel->call('platform:permissions:sync'));
            self::assertSame(0, $app['db']->table('fixture_audit')->count());
            self::assertSame(0, $kernel->call('platform:access:bootstrap', ['--user-id' => '42']));
            $app['auth']->guard()->setUser($admin->fresh());

            $roles = $app->make(RoleService::class);
            $users = $app->make(UserAccessService::class);
            $permissions = $app->make(PermissionService::class);
            $reader = $roles->create('reader');
            $roles->assignPermissions($reader->id, [$old->name]);
            $users->assignRoles($member, [$reader->id]);
            $users->assignPermissions($member, [$old->name]);
            $app->instance('fixture.grants', new CatalogFixture([]));
            self::assertSame(0, $kernel->call('platform:permissions:sync'));
            self::assertStringContainsString($old->name, $kernel->output());
            self::assertSame([$old->name], $users->effectivePermissions($member));
            $users->removePermissions($member, [$old->name]);
            self::assertTrue($member->can($old->name));
            self::assertSame([$old->name], $permissions->obsolete());

            $audit->fail = true;
            try {
                $permissions->removeObsolete($old->name);
                self::fail('Expected the failed audit to roll back permission deletion.');
            } catch (RuntimeException $failure) {
                self::assertSame('fixture audit failure', $failure->getMessage());
            }
            self::assertTrue($member->fresh()->can($old->name));
            self::assertSame(8, $app['db']->table('fixture_audit')->count());
            $audit->fail = false;
            $permissions->removeObsolete($old->name);
            self::assertFalse($member->fresh()->can($old->name));
            self::assertSame([], $roles->permissions($reader->id));
            self::assertSame([], $permissions->obsolete());

            $app['auth']->guard()->setUser($member->fresh());
            $this->expectException(AuthorizationException::class);
            try {
                $users->assignPermissions($member, [AccessPermissions::USER_MANAGE_PERMISSIONS]);
            } finally {
                self::assertSame([], $member->fresh()->getDirectPermissions()->all());
                $entries = $app['db']->table('fixture_audit')->orderBy('id')->pluck('entry')
                    ->map(static fn (string $entry): array => json_decode($entry, associative: true, flags: JSON_THROW_ON_ERROR))->all();
                self::assertSame(array_fill(0, 9, 'vnrlabs/access-control'), array_column($entries, 'packageName'));
                self::assertSame([
                    'role.created', 'role.permissions-changed', 'user.roles-changed',
                    'role.created', 'role.permissions-changed', 'user.roles-changed',
                    'user.permissions-changed', 'user.permissions-changed', 'permission.deleted',
                ], array_column($entries, 'action'));
                self::assertSame(['type' => 'cli', 'id' => 'platform:access:bootstrap'], $entries[0]['actor']);
                self::assertSame(['type' => 'user', 'id' => (string) $admin->id], $entries[8]['actor']);
                self::assertSame(array_fill(0, 9, null), array_column($entries, 'effectiveActor'));
            }
        });
    }
}
