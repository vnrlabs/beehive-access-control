<?php

declare(strict_types=1);

use Illuminate\Foundation\Application;
use Spatie\Permission\Exceptions\GuardDoesNotMatch;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\PermissionEnvironment;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/Fixtures/NativeHost.php';

final class NativeSchemaTest extends AccessHostTestCase
{
    public function test_native_tables_numeric_and_uuid_grants_and_common_guard(): void
    {
        foreach ([false, true] as $uuid) {
            $this->inHost(function (Application $app) use ($uuid): void {
                $migration = NativeHost::install($app, uuid: $uuid, customTables: $uuid);
                $schema = $app['db']->connection()->getSchemaBuilder();
                $permissions = $app['config']->get('permission.table_names.permissions');
                self::assertTrue($schema->hasIndex($permissions, ['package_name']));
                self::assertTrue(collect($schema->getColumns($permissions))->firstWhere('name', 'package_name')['nullable']);
                self::assertCount(6, $schema->getTableListing());
                foreach ($app['config']->get('permission.table_names') as $name) {
                    self::assertTrue($schema->hasTable($name));
                }
                self::assertFalse($app['config']->get('permission.teams'));
                self::assertFalse($app['config']->get('permission.enable_wildcard_permission'));
                self::assertSame('web', $app->make(PermissionEnvironment::class)->guard());

                $id = $uuid ? '8bc71194-b952-45b3-80a8-b67d8787e6ed' : 42;
                $account = $uuid ? UuidAccount::query()->create(['id' => $id]) : AccessAccount::query()->create(['id' => $id]);
                $permission = Permission::create(['name' => 'fixture.item.read', 'guard_name' => 'web']);
                $role = Role::create(['name' => 'reader', 'guard_name' => 'web']);
                $role->givePermissionTo($permission);
                $account->assignRole($role);
                $account->givePermissionTo($permission);
                $account->assignRole($role);
                self::assertSame($id, $account->fresh()->getKey());
                self::assertCount(1, $account->roles()->get());
                self::assertCount(1, $account->permissions()->get());
                $app['auth']->guard('web')->setUser($account);
                self::assertTrue($app['auth']->guard('web')->user()->can($permission->name));
                self::assertTrue($app['auth']->guard('bearer')->user()->can($permission->name));

                $foreign = Role::create(['name' => 'foreign', 'guard_name' => 'bearer']);
                try {
                    $account->assignRole($foreign);
                    self::fail('Expected a guard mismatch.');
                } catch (GuardDoesNotMatch) {
                    self::assertSame(['reader'], $account->fresh()->getRoleNames()->all());
                }

                $migration->down();
                self::assertCount(1, $schema->getTableListing());
                self::assertTrue($schema->hasTable('fixture_accounts'));
            });
        }
    }
}
