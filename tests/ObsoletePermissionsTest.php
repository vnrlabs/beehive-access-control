<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\PermissionService;
use VnrLabs\Beehive\PlatformContracts\PermissionContributor;
use VnrLabs\Beehive\PlatformContracts\PermissionDefinition;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/Fixtures/ManagementHost.php';

final class ObsoletePermissionsTest extends AccessHostTestCase
{
    public function test_obsolete_permissions_remain_effective_until_authorized_explicit_removal(): void
    {
        $this->inHost(function (Application $app): void {
            $hooks = ManagementHost::install($app);
            $actor = ManagementHost::authenticate($app, [AccessPermissions::PERMISSION_READ, AccessPermissions::PERMISSION_DELETE]);
            $role = Role::create(['name' => 'editor', 'guard_name' => 'web']);
            $old = Permission::create(['name' => 'fixture.item.archive', 'guard_name' => 'web']);
            $foreign = Permission::create(['name' => $old->name, 'guard_name' => 'bearer']);
            $actor->assignRole($role)->givePermissionTo($old);
            $role->givePermissionTo($old, AccessPermissions::USER_READ);
            $service = $app->make(PermissionService::class);

            self::assertNotEmpty($service->groupedDefinitions());
            self::assertNotNull($service->definition(AccessPermissions::USER_READ)?->translationKey);
            self::assertSame([$old->name], $service->obsolete());
            self::assertTrue($actor->can($old->name));
            try {
                $service->removeObsolete(AccessPermissions::USER_READ);
                self::fail('Expected an active permission to be protected.');
            } catch (InvalidArgumentException $failure) {
                self::assertSame('access-control::access.permission_active', $failure->getMessage());
            }

            $service->removeObsolete($old->name);
            self::assertSame([], $service->obsolete());
            self::assertNull($old->fresh());
            self::assertNotNull($foreign->fresh());
            self::assertSame([AccessPermissions::USER_READ], $role->fresh()->permissions()->pluck('name')->all());
            self::assertFalse($actor->can($old->name));
            self::assertTrue($actor->can(AccessPermissions::USER_READ));
            self::assertSame(['permission.deleted'], $app['db']->table('fixture_audit')->pluck('action')->all());
            self::assertCount(2, $hooks->actions);
            self::assertSame(['name' => $old->name], $hooks->actions[1][1]['old']);
            self::assertSame([], $hooks->actions[1][1]['new']);
        });
    }

    public function test_catalogue_failure_and_missing_grants_prevent_deletion(): void
    {
        $this->inHost(function (Application $app): void {
            $hooks = ManagementHost::install($app);
            $actor = ManagementHost::authenticate($app, []);
            $old = Permission::create(['name' => 'fixture.item.archive', 'guard_name' => 'web']);
            $service = $app->make(PermissionService::class);
            foreach ([$service->obsolete(...), $service->catalogue(...), fn () => $service->removeObsolete($old->name)] as $operation) {
                try {
                    $operation();
                    self::fail('Expected default denial.');
                } catch (AuthorizationException) {
                    self::assertNotNull($old->fresh());
                }
            }
            $actor->givePermissionTo(AccessPermissions::PERMISSION_DELETE);
            $app->instance('broken.permission-contributor', new class implements PermissionContributor
            {
                public function permissions(): iterable
                {
                    yield new PermissionDefinition('fixture.item.read', 'fixture::permissions.read', packageName: 'example/other');
                }
            });
            $app->tag('broken.permission-contributor', 'beehive.permissions');

            try {
                $service->removeObsolete($old->name);
                self::fail('Expected catalogue discovery failure.');
            } catch (InvalidArgumentException $failure) {
                self::assertSame('platform-contracts::exceptions.invalid_permission_owner', $failure->getMessage());
            }
            self::assertNotNull($old->fresh());
            self::assertSame(['definitions', 'definition', 'groupedDefinitions', 'obsolete', 'catalogue', 'removeObsolete'], array_values(array_diff(get_class_methods($service), ['__construct'])));
            self::assertSame(0, $app['db']->table('fixture_audit')->count());
            self::assertSame([], $hooks->actions);
        });
    }
}
