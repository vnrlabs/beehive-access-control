<?php

declare(strict_types=1);

use Composer\InstalledVersions;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\PermissionService;
use VnrLabs\Beehive\PlatformContracts\PermissionDefinition;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/Fixtures/ManagementHost.php';
require_once __DIR__.'/CatalogTest.php';

final class PermissionCatalogueTest extends AccessHostTestCase
{
    public function test_catalogue_combines_current_definitions_with_guard_scoped_history(): void
    {
        $this->inHost(function (Application $app): void {
            ManagementHost::install($app);
            ManagementHost::authenticate($app, [AccessPermissions::PERMISSION_READ]);
            foreach ([
                'fixture.old.installed' => 'vnrlabs/access-control',
                'fixture.old.root' => InstalledVersions::getRootPackage()['name'],
                'fixture.old.absent' => 'example/removed',
                'fixture.old.unknown' => null,
                'fixture.old.virtual' => 'illuminate/database',
            ] as $key => $package) {
                Permission::create(['name' => $key, 'guard_name' => 'web'])->forceFill(['package_name' => $package])->save();
            }
            Permission::create(['name' => 'fixture.old.foreign', 'guard_name' => 'bearer']);
            $unsynchronized = new PermissionDefinition('fixture.item.read', 'fixture::permissions.label', packageName: 'example/fixture');
            $app->instance('fixture.catalog', new CatalogFixture([$unsynchronized]));
            $app->tag('fixture.catalog', 'beehive.permissions');
            $service = $app->make(PermissionService::class);
            $rows = collect($service->catalogue())->keyBy('key');
            self::assertTrue($rows[AccessPermissions::AUDIT_READ]->assignable());
            self::assertTrue($rows[AccessPermissions::AUDIT_READ]->definition->isAuditRead);
            self::assertSame('unsynchronized', $rows[$unsynchronized->abilityKey]->status);
            self::assertFalse($rows[$unsynchronized->abilityKey]->assignable());
            self::assertSame($unsynchronized, $rows[$unsynchronized->abilityKey]->definition);
            self::assertNull(Permission::query()->where('name', $unsynchronized->abilityKey)->first());
            self::assertSame('installed', $rows['fixture.old.installed']->installation);
            self::assertSame('installed', $rows['fixture.old.root']->installation);
            self::assertSame('absent', $rows['fixture.old.virtual']->installation);
            self::assertSame('absent', $rows['fixture.old.absent']->installation);
            self::assertSame('unknown', $rows['fixture.old.unknown']->installation);
            self::assertSame('obsolete', $rows['fixture.old.installed']->status);
            self::assertSame('vnrlabs/access-control', $rows['fixture.old.installed']->packageName);
            self::assertNull($rows['fixture.old.installed']->definition);
            self::assertFalse($rows->has('fixture.old.foreign'));

            $app->instance('fixture.catalog', new CatalogFixture([$unsynchronized, $unsynchronized]));
            $this->expectException(InvalidArgumentException::class);
            $service->catalogue();
        });
    }
}
