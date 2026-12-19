<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Foundation\Application;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;

require_once __DIR__.'/AccessHostTestCase.php';
require_once __DIR__.'/Fixtures/NativeHost.php';

final class ResourceAuthorizationTest extends AccessHostTestCase
{
    public function test_replacing_a_resource_policy_preserves_operation_grants_and_query_scope(): void
    {
        $this->inHost(function (Application $app): void {
            NativeHost::install($app);
            $app['db']->connection()->getSchemaBuilder()->create('fixture_documents', static function ($table): void {
                $table->id();
                $table->integer('owner_id');
                $table->integer('tenant_id');
            });
            DocumentFixture::query()->insert([
                ['id' => 1, 'owner_id' => 1, 'tenant_id' => 1],
                ['id' => 2, 'owner_id' => 2, 'tenant_id' => 1],
                ['id' => 3, 'owner_id' => 1, 'tenant_id' => 2],
            ]);
            $owner = AccessAccount::query()->create(['id' => 1]);
            $peer = AccessAccount::query()->create(['id' => 2]);
            $guest = AccessAccount::query()->create(['id' => 3]);
            $permission = Permission::create(['name' => DocumentReaderFixture::READ, 'guard_name' => 'web']);
            $owner->givePermissionTo($permission);
            $peer->givePermissionTo($permission);
            $gate = $app->make(Gate::class);
            $gate->policy(DocumentFixture::class, OwnerPolicyFixture::class);

            self::assertSame(1, (new DocumentReaderFixture($gate->forUser($owner)))->read(1));
            $this->assertDenied(fn () => (new DocumentReaderFixture($gate->forUser($peer)))->read(1));
            $gate->policy(DocumentFixture::class, CrossOwnerPolicyFixture::class);
            self::assertSame(1, (new DocumentReaderFixture($gate->forUser($peer)))->read(1));
            $this->assertDenied(fn () => (new DocumentReaderFixture($gate->forUser($guest)))->read(1));

            $reader = new DocumentReaderFixture($gate->forUser($owner));
            self::assertSame([1], $reader->list());
            self::assertSame(1, $reader->count());
            $this->expectException(ModelNotFoundException::class);
            $reader->read(3);
        });
    }

    public function test_allowlisted_resource_callback_and_native_grant_union_are_independent(): void
    {
        $this->inHost(function (Application $app): void {
            NativeHost::install($app);
            $actor = AccessAccount::query()->create(['id' => 1]);
            $role = Role::create(['name' => 'reader', 'guard_name' => 'web']);
            $permission = Permission::create(['name' => DocumentReaderFixture::READ, 'guard_name' => 'web']);
            $role->givePermissionTo($permission);
            $actor->assignRole($role);
            $actor->givePermissionTo($permission);
            $gate = $app->make(Gate::class);
            $gate->policy(DocumentFixture::class, OwnerPolicyFixture::class);
            $gate->before(static function (AccessAccount $subject, string $ability, array $args): ?bool {
                $resource = $args[0] ?? null;

                return $ability === 'access' && $resource instanceof DocumentFixture && $resource->id === 4 ? true : null;
            });

            self::assertTrue($gate->forUser($actor->fresh())->allows('access', new DocumentFixture(['id' => 4, 'owner_id' => 2])));
            self::assertFalse($gate->forUser($actor->fresh())->allows('access', new DocumentFixture(['id' => 5, 'owner_id' => 2])));
            $actor->revokePermissionTo($permission);
            self::assertTrue($actor->fresh()->can(DocumentReaderFixture::READ));
            $actor->removeRole($role);
            self::assertFalse($actor->fresh()->can(DocumentReaderFixture::READ));
        });
    }

    private function assertDenied(Closure $work): void
    {
        try {
            $work();
            self::fail('Expected Gate denial.');
        } catch (AuthorizationException $failure) {
            self::assertInstanceOf(AuthorizationException::class, $failure);
        }
    }
}

final class DocumentFixture extends Model
{
    protected $table = 'fixture_documents';

    protected $guarded = [];
}

final class OwnerPolicyFixture
{
    public function access(AccessAccount $actor, DocumentFixture $document): bool
    {
        return $document->owner_id === $actor->getKey();
    }
}

final class CrossOwnerPolicyFixture
{
    public function access(AccessAccount $actor, DocumentFixture $document): bool
    {
        return true;
    }
}

final readonly class DocumentReaderFixture
{
    public const string READ = 'fixture.document.read';

    public function __construct(private Gate $gate) {}

    public function read(int $id): int
    {
        $this->gate->authorize(self::READ);
        $document = DocumentFixture::query()->where('tenant_id', 1)->findOrFail($id);
        $this->gate->authorize('access', $document);

        return $document->getKey();
    }

    public function list(): array
    {
        $this->gate->authorize(self::READ);

        return DocumentFixture::query()->where('tenant_id', 1)->where('owner_id', 1)->pluck('id')->all();
    }

    public function count(): int
    {
        $this->gate->authorize(self::READ);

        return DocumentFixture::query()->where('tenant_id', 1)->where('owner_id', 1)->count();
    }
}
