<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Foundation\Application;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\PermissionService;
use VnrLabs\Beehive\PlatformContracts\PermissionCatalog;
use VnrLabs\Beehive\PlatformContracts\PermissionContributor;
use VnrLabs\Beehive\PlatformContracts\PermissionDefinition;

require_once __DIR__.'/AccessHostTestCase.php';

final class CatalogTest extends AccessHostTestCase
{
    public function test_native_tag_discovery_and_gate_protected_catalog_reads(): void
    {
        $this->inHost(function (Application $app): void {
            $catalog = $app->make(PermissionCatalog::class);
            self::assertCount(11, $core = $catalog->discover());
            foreach ($core as $key => $item) {
                self::assertStringStartsWith('access-control.', $key);
                self::assertNotSame($item->translationKey, __($item->translationKey));
                self::assertSame('vnrlabs/access-control', $item->packageName);
                self::assertSame($key === AccessPermissions::AUDIT_READ, $item->isAuditRead);
                self::assertSame($item->isAuditRead ? 'Audit' : 'Access management', __($item->groupKey));
            }
            self::assertEquals([AccessPermissions::AUDIT_READ => $core[AccessPermissions::AUDIT_READ]], $catalog->auditReadPermissions());
            self::assertSame([
                AccessPermissions::AUDIT_READ, AccessPermissions::PERMISSION_DELETE, AccessPermissions::PERMISSION_READ,
                AccessPermissions::ROLE_CREATE, AccessPermissions::ROLE_DELETE, AccessPermissions::ROLE_MANAGE_PERMISSIONS,
                AccessPermissions::ROLE_READ, AccessPermissions::ROLE_UPDATE, AccessPermissions::USER_MANAGE_PERMISSIONS,
                AccessPermissions::USER_MANAGE_ROLES, AccessPermissions::USER_READ,
            ], array_keys($core));
            $app->instance('fixture.empty', new CatalogFixture([]));
            $app->instance('fixture.permission', new CatalogFixture([new PermissionDefinition('fixture.item.read', 'fixture::permissions.read', 'fixture')]));
            $app->tag(['fixture.empty', 'fixture.permission'], 'beehive.permissions');
            self::assertCount(12, $catalog->discover());
            $management = $app->make(PermissionService::class);
            try {
                $management->definitions();
                self::fail('Expected Gate to deny the guest.');
            } catch (AuthorizationException) {
                self::assertCount(12, $catalog->discover());
            }
            $app->make(Gate::class)->define(AccessPermissions::PERMISSION_READ, static fn ($user = null): bool => true);
            self::assertSame('fixture::permissions.read', $management->definition('fixture.item.read')->translationKey);
            self::assertCount(1, $management->groupedDefinitions()['fixture']);
        });
    }

    public function test_host_catalogue_is_preserved_and_protected_reads_expose_its_metadata(): void
    {
        $legacy = new PermissionDefinition('fixture.item.read', 'fixture::permissions.read');
        $audit = new PermissionDefinition('project.audit.read', 'platform-contracts::permissions.audit_read', 'fixture', 'fixture/project', true);
        $reads = 0;
        $shared = new PermissionCatalog(static function () use ($legacy, $audit, &$reads): iterable {
            $reads++;

            yield new CatalogFixture([$audit, $legacy]);
        });

        $this->inHost(function (Application $app) use ($shared, $legacy, $audit, &$reads): void {
            self::assertSame($shared, $app->make(PermissionCatalog::class));
            $app->tag('fixture.unresolvable', 'beehive.permissions');
            $service = $app->make(PermissionService::class);
            try {
                $service->groupedDefinitions();
                self::fail('Expected the host catalogue to remain protected.');
            } catch (AuthorizationException) {
                self::assertSame(0, $reads);
            }

            $app->make(Gate::class)->define(AccessPermissions::PERMISSION_READ, static fn ($user = null): bool => true);
            self::assertSame([$legacy, $audit], $service->definitions());
            self::assertSame($audit, $service->definition($audit->abilityKey));
            self::assertSame(['' => [$legacy], 'fixture' => [$audit]], $service->groupedDefinitions());
            self::assertSame('fixture/project', $audit->packageName);
            self::assertTrue($audit->isAuditRead);
            self::assertNull($legacy->packageName);
            self::assertSame('Read audit entries', __($audit->translationKey));
            self::assertSame(3, $reads);
        }, configure: static fn (Application $app) => $app->instance(PermissionCatalog::class, $shared));
    }

    public function test_malformed_or_duplicate_definitions_fail_without_partial_catalogue(): void
    {
        $this->inHost(function (Application $app): void {
            $app->tag('fixture.bad', 'beehive.permissions');
            foreach ([['bad'], [new PermissionDefinition('fixture.Bad.key', 'label')], [new PermissionDefinition(AccessPermissions::ROLE_CREATE, 'label')]] as $i => $invalid) {
                $app->instance('fixture.bad', new CatalogFixture($invalid));
                try {
                    $app->make(PermissionCatalog::class)->discover();
                    self::fail('Expected invalid catalogue data to fail.');
                } catch (InvalidArgumentException $failure) {
                    self::assertSame($i === 2 ? 'platform-contracts::exceptions.duplicate_permission_definition' : 'platform-contracts::exceptions.invalid_permission_definition', $failure->getMessage());
                }
            }
        });
    }
}

final readonly class CatalogFixture implements PermissionContributor
{
    public function __construct(private array $items) {}

    public function permissions(): iterable
    {
        yield from $this->items;
    }
}
