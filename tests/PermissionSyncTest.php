<?php

declare(strict_types=1);

use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\PlatformContracts\PermissionCatalog;
use VnrLabs\Beehive\PlatformContracts\PermissionDefinition;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/Fixtures/NativeHost.php';
require_once __DIR__.'/CatalogTest.php';

final class PermissionSyncTest extends AccessHostTestCase
{
    public function test_command_is_idempotent_keeps_existing_grants_and_reports_obsolete_keys(): void
    {
        $this->inHost(function (Application $app): void {
            NativeHost::install($app);
            self::assertSame(0, Permission::query()->count());
            $fixture = 'fixture.item.read';
            $retired = 'fixture.item.retired';
            $permission = Permission::create(['name' => $retired, 'guard_name' => 'web']);
            $role = Role::create(['name' => 'reader', 'guard_name' => 'web']);
            $role->givePermissionTo($permission);
            $owner = AccessAccount::query()->create(['id' => 1]);
            $owner->assignRole($role);
            $app->instance('fixture.catalog', new CatalogFixture([new PermissionDefinition($fixture, 'fixture::permissions.label', packageName: 'example/fixture')]));
            $app->tag('fixture.catalog', 'beehive.permissions');
            $kernel = $app->make(Kernel::class);

            self::assertSame(0, $kernel->call('platform:permissions:sync'));
            $output = $kernel->output();
            self::assertStringContainsString('Created: 12', $output);
            self::assertStringContainsString($retired, $output);
            self::assertSame('example/fixture', $app->make(PermissionCatalog::class)->discover()[$fixture]->packageName);
            self::assertNull($permission->fresh()->package_name);
            self::assertSame('example/fixture', Permission::findByName($fixture, 'web')->package_name);
            $role->givePermissionTo($fixture);
            $ids = Permission::query()->pluck('id', 'name')->all();
            $app->instance('fixture.catalog', new CatalogFixture([new PermissionDefinition($fixture, 'fixture::permissions.updated', packageName: 'example/fixture')]));
            self::assertSame(0, $kernel->call('platform:permissions:sync'));
            self::assertStringContainsString('Created: 0', $kernel->output());
            self::assertSame($ids, Permission::query()->pluck('id', 'name')->all());
            self::assertSame('fixture::permissions.updated', $app->make(PermissionCatalog::class)->discover()[$fixture]->translationKey);

            $app->instance('fixture.catalog', new CatalogFixture([]));
            self::assertSame(0, $kernel->call('platform:permissions:sync'));
            self::assertStringContainsString($fixture, $kernel->output());
            self::assertSame($ids[$retired], $permission->fresh()->getKey());
            self::assertSame('example/fixture', Permission::findByName($fixture, 'web')->package_name);
            self::assertTrue($owner->fresh()->can($fixture));
            self::assertTrue($owner->fresh()->can($retired));
        });
    }

    public function test_catalogue_and_storage_failures_leave_no_partial_sync(): void
    {
        $this->inHost(function (Application $app): void {
            NativeHost::install($app);
            $kernel = $app->make(Kernel::class);
            $app->instance('fixture.catalog', new CatalogFixture([
                new PermissionDefinition('fixture.item.read', 'fixture::label.read', packageName: 'first/fixture'),
                new PermissionDefinition('fixture.item.read', 'fixture::label.read', packageName: 'second/fixture'),
            ]));
            $app->tag('fixture.catalog', 'beehive.permissions');
            try {
                $kernel->call('platform:permissions:sync');
                self::fail('Expected duplicate rejection.');
            } catch (InvalidArgumentException) {
                self::assertSame(0, Permission::query()->count());
            }

            $app->instance('fixture.catalog', new CatalogFixture([]));
            Permission::creating(static function (Permission $permission): void {
                if ($permission->name === 'access-control.role.read') {
                    throw new RuntimeException('fixture storage failed');
                }
            });
            try {
                $kernel->call('platform:permissions:sync');
                self::fail('Expected native storage failure.');
            } catch (RuntimeException $failure) {
                self::assertSame('fixture storage failed', $failure->getMessage());
                self::assertSame(0, Permission::query()->count());
            }
        });
    }
}
