<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\RoleService;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/Fixtures/ManagementHost.php';

final class RoleLifecycleTest extends AccessHostTestCase
{
    public function test_authorized_role_lifecycle_preserves_identity_and_unrelated_grants(): void
    {
        $this->inHost(function (Application $app): void {
            $hooks = ManagementHost::install($app);
            ManagementHost::authenticate($app, [AccessPermissions::ROLE_READ, AccessPermissions::ROLE_CREATE, AccessPermissions::ROLE_UPDATE, AccessPermissions::ROLE_DELETE]);
            $roles = $app->make(RoleService::class);
            $foreign = Role::create(['name' => 'foreign', 'guard_name' => 'bearer']);

            $created = $roles->create('member');
            self::assertSame(['member'], array_column($roles->list(), 'name'));
            self::assertEquals($created, $roles->get($created->id));
            $target = AccessAccount::query()->create(['id' => 2]);
            $direct = Permission::create(['name' => 'fixture.item.read', 'guard_name' => 'web']);
            $native = Role::findById($created->id, 'web');
            $native->givePermissionTo($direct);
            $target->assignRole($native);
            $target->givePermissionTo($direct);

            foreach (['', 'member'] as $i => $bad) {
                try {
                    $roles->create($bad);
                    self::fail('Expected invalid or duplicate name.');
                } catch (InvalidArgumentException $failure) {
                    self::assertSame($i === 0 ? 'access-control::access.invalid_role_name' : 'access-control::access.role_conflict', $failure->getMessage());
                }
            }

            $roles->rename($created->id, 'editor');
            $roles->rename($created->id, 'editor');
            self::assertSame('editor', $roles->get($created->id)->name);
            self::assertSame(['editor'], $target->fresh()->getRoleNames()->all());
            self::assertSame([$direct->name], $native->fresh()->permissions()->pluck('name')->all());
            $roles->delete($created->id);

            self::assertSame([], $roles->list());
            self::assertSame([], $target->fresh()->getRoleNames()->all());
            self::assertTrue($target->fresh()->can($direct->name));
            self::assertNotNull($foreign->fresh());
            self::assertSame(['role.created', 'role.renamed', 'role.deleted'], $app['db']->table('fixture_audit')->pluck('action')->all());
            self::assertCount(6, $hooks->actions);
        });
    }

    public function test_each_role_operation_denies_before_read_or_mutation(): void
    {
        $this->inHost(function (Application $app): void {
            $hooks = ManagementHost::install($app);
            $actor = ManagementHost::authenticate($app, []);
            $role = Role::create(['name' => 'administrator', 'guard_name' => 'web']);
            $actor->assignRole($role);
            $service = $app->make(RoleService::class);
            foreach ([
                $service->list(...), fn () => $service->get($role->getKey()), fn () => $service->create('denied'),
                fn () => $service->rename($role->getKey(), 'denied'), fn () => $service->delete($role->getKey()),
            ] as $operation) {
                try {
                    $operation();
                    self::fail('Expected a denied role operation.');
                } catch (AuthorizationException) {
                    self::assertSame('administrator', $role->fresh()->name);
                }
            }
            self::assertSame(0, $app['db']->table('fixture_audit')->count());
            self::assertSame([], $hooks->actions);
        });
    }
}
