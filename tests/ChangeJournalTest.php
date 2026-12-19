<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\AccessPermissions;
use VnrLabs\Beehive\AccessControl\Changes\ChangeJournal;
use VnrLabs\Beehive\AccessControl\Changes\ChangePlan;
use VnrLabs\Beehive\AccessControl\Changes\ChangeResult;
use VnrLabs\Beehive\AccessControl\PermissionSync;
use VnrLabs\Beehive\AccessControl\RoleService;
use VnrLabs\Beehive\PlatformContracts\AuditEntry;
use VnrLabs\Beehive\PlatformContracts\AuditEntryFactory;
use VnrLabs\Beehive\PlatformContracts\AuditRecorder;
use VnrLabs\Beehive\PlatformContracts\CorrelationId;
use VnrLabs\Beehive\PlatformContracts\PermissionCatalog;
use VnrLabs\Beehive\PlatformContracts\RequestContext;
use VnrLabs\Beehive\PlatformContracts\RequestId;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/Fixtures/NativeHost.php';
require_once __DIR__.'/Fixtures/ChangeFixtures.php';

final class ChangeJournalTest extends AccessHostTestCase
{
    public function test_outer_commit_order_safe_attribution_and_noop(): void
    {
        $this->inHost(function (Application $app): void {
            [$db, $role, $owner, $journal, $audit, $hooks] = $this->fixture($app);
            $timeline = [];
            $hooks->observe = static function (string $name) use (&$timeline, $role): void {
                $timeline[] = [$name, $role->fresh()->name];
            };
            $audit->observe = static function (AuditEntry $entry) use (&$timeline, $role): void {
                $timeline[] = ['audit', $role->fresh()->name];
            };
            $db->beginTransaction();
            $this->rename($journal, $db, $role, 'editor');
            self::assertSame([['access-control.change.before', 'reader'], ['audit', 'editor']], $timeline);
            $db->commit();
            self::assertSame(['access-control.change.after', 'editor'], $timeline[2]);
            $this->rename($journal, $db, $role, 'editor');
            self::assertCount(2, $hooks->actions);

            $entry = json_decode($db->table('fixture_audit')->value('entry'), true, flags: JSON_THROW_ON_ERROR);
            self::assertSame(['type' => 'user', 'id' => (string) $owner->getKey()], $entry['actor']);
            self::assertSame('request-fixture', $entry['requestId']['value']);
            self::assertSame($entry['operationId'], $hooks->actions[0][2]->operationId);
            self::assertSame($entry['operationId'], $hooks->actions[1][2]->operationId);
            self::assertSame(['name' => 'reader'], $hooks->actions[0][1]['old']);
            self::assertSame(['name' => 'editor'], $hooks->actions[1][1]['new']);
        });
    }

    public function test_before_and_audit_failure_stop_writes_while_after_failure_keeps_the_commit(): void
    {
        $this->inHost(function (Application $app): void {
            [$db, $role, , $journal, $audit, $hooks] = $this->fixture($app);
            $hooks->observe = static fn () => throw new RuntimeException('fixture before failure');
            $this->fails('fixture before failure', fn () => $this->rename($journal, $db, $role, 'changed'));
            self::assertSame('reader', $role->fresh()->name);
            $hooks->observe = null;
            $audit->fail = true;
            $this->fails('fixture audit failure', fn () => $this->rename($journal, $db, $role, 'changed'));
            self::assertSame('reader', $role->fresh()->name);
            self::assertSame(0, $db->table('fixture_audit')->count());
            self::assertSame(['access-control.change.before', 'access-control.change.before'], array_column($hooks->actions, 0));

            $audit->fail = false;
            $hooks->observe = static function (string $name): void {
                if ($name === 'access-control.change.after') {
                    throw new RuntimeException('fixture after failure');
                }
            };
            $this->fails('fixture after failure', fn () => $this->rename($journal, $db, $role, 'changed'));
            self::assertSame('changed', $role->fresh()->name);
            self::assertSame(1, $db->table('fixture_audit')->count());
        });
    }

    public function test_outer_rollback_clears_grant_cache_and_optional_hooks_do_not_replace_required_audit(): void
    {
        $this->inHost(function (Application $app): void {
            [$db, $role, $owner, $journal, , $hooks] = $this->fixture($app);
            $permission = Permission::create(['name' => 'fixture.item.read', 'guard_name' => 'web']);
            $owner->assignRole($role);
            $db->beginTransaction();
            $journal->run($db, static fn () => new ChangePlan('access-control.role.permissions.assign', 'role.permissions-changed', 'role', (string) $role->getKey(), ['permissions' => []], ['permissions' => [$permission->name]], static function () use ($role, $permission): ChangeResult {
                $role->givePermissionTo($permission);

                return new ChangeResult((string) $role->getKey(), ['permissions' => $role->permissions()->pluck('name')->all()]);
            }));
            self::assertTrue($owner->fresh()->can($permission->name));
            $db->rollBack();
            self::assertFalse($owner->fresh()->can($permission->name));
            self::assertSame(0, $db->table('fixture_audit')->count());
            self::assertSame(['access-control.change.before'], array_column($hooks->actions, 0));

            $app->forgetInstance(AuditRecorder::class);
            $this->fails('access-control::access.audit_required', fn () => $this->rename($journal, $db, $role, 'blocked'));
            self::assertSame('reader', $role->fresh()->name);
            $db->getSchemaBuilder()->drop('fixture_audit');
            AuditFixture::bind($app);
            $app->forgetInstance(HookDispatcher::class);
            $this->rename($journal, $db, $role, 'allowed');
            self::assertSame('allowed', $role->fresh()->name);
        });
    }

    public function test_authorized_service_records_package_event_and_keeps_hook_attribution(): void
    {
        $this->inHost(function (Application $app): void {
            [$db, $role, $owner, , $audit, $hooks] = $this->fixture($app);
            $app->make(PermissionSync::class)->sync();
            $definition = $app->make(PermissionCatalog::class)->auditReadPermissions()[AccessPermissions::AUDIT_READ];
            $owner->assignRole($role)->givePermissionTo(AccessPermissions::ROLE_MANAGE_PERMISSIONS);
            self::assertFalse($owner->can($definition->abilityKey));
            $app->instance(AuditEntryFactory::class, new AuditEntryFactory('fixture/host'));
            $entry = null;
            $audit->observe = static function (AuditEntry $recorded) use (&$entry): void {
                $entry = $recorded;
            };

            $app->make(RoleService::class)->assignPermissions($role->id, [$definition->abilityKey]);
            self::assertTrue($owner->fresh()->can($definition->abilityKey));
            self::assertInstanceOf(AuditEntry::class, $entry);
            self::assertSame($definition->packageName, $entry->packageName);
            self::assertSame('role.permissions-changed', $entry->action);
            self::assertSame((string) $role->id, $entry->subjectId);
            self::assertSame((string) $owner->id, $entry->actor?->id);
            self::assertNull($entry->effectiveActor);
            self::assertSame('access-control.role.permissions.assign', $hooks->actions[0][1]['operation']);
            self::assertSame($hooks->actions[0][2]->operationId, $entry->operationId);
            self::assertEquals($hooks->actions[0][2]->occurredAt, $entry->occurredAt);
            self::assertSame($hooks->actions[0][2]->requestId, $entry->requestId);
            self::assertSame($hooks->actions[0][2]->correlationId, $entry->correlationId);
            self::assertSame([$definition->abilityKey], $entry->changes->jsonSerialize()[0]['after']['value']);
            self::assertSame(1, $db->table('fixture_audit')->count());
        });
    }

    private function fixture(Application $app): array
    {
        NativeHost::install($app);
        $db = $app['db']->connection();
        $audit = AuditFixture::bind($app);
        $hooks = new AccessHookFixture;
        $app->instance(HookDispatcher::class, $hooks);
        $owner = AccessAccount::query()->create(['id' => 1]);
        $app['auth']->guard()->setUser($owner);
        $app->instance(RequestContext::class, new class implements RequestContext
        {
            public function requestId(): ?RequestId
            {
                return new RequestId('request-fixture');
            }

            public function correlationId(): ?CorrelationId
            {
                return new CorrelationId('correlation-fixture');
            }
        });

        return [$db, Role::create(['name' => 'reader', 'guard_name' => 'web']), $owner, $app->make(ChangeJournal::class), $audit, $hooks];
    }

    private function rename(ChangeJournal $journal, Connection $db, Role $role, string $name): void
    {
        $journal->run($db, static function () use ($role, $name): ChangePlan {
            $locked = Role::query()->lockForUpdate()->findOrFail($role->getKey());

            return new ChangePlan('access-control.role.rename', 'role.renamed', 'role', (string) $locked->getKey(), ['name' => $locked->name], ['name' => $name], static function () use ($locked, $name): ChangeResult {
                $locked->update(['name' => $name]);

                return new ChangeResult((string) $locked->getKey(), ['name' => $locked->fresh()->name]);
            });
        });
    }

    private function fails(string $message, Closure $work): void
    {
        try {
            $work();
            self::fail('Expected mutation failure.');
        } catch (RuntimeException|LogicException $failure) {
            self::assertSame($message, $failure->getMessage());
        }
    }
}
