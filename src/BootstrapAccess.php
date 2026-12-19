<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\AccessControl;

use Illuminate\Auth\AuthManager;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Model;
use InvalidArgumentException;
use LogicException;
use Spatie\Permission\Models\Role;
use VnrLabs\Beehive\AccessControl\Changes\ChangeJournal;
use VnrLabs\Beehive\AccessControl\Changes\ChangePlan;
use VnrLabs\Beehive\AccessControl\Changes\ChangeResult;
use VnrLabs\Beehive\PlatformContracts\ActorReference;
use VnrLabs\Beehive\PlatformContracts\AuditRecorder;
use VnrLabs\Beehive\PlatformContracts\PermissionDefinition;

/** @internal Trusted entry point for the explicit bootstrap command. */
final readonly class BootstrapAccess
{
    public function __construct(
        private AuthManager $auth,
        private Repository $config,
        private Container $container,
        private PermissionEnvironment $environment,
        private AccountTarget $targets,
        private RoleStore $roles,
        private PermissionSync $sync,
        private PermissionGrants $grants,
        private ManagementPermissionContributor $contributor,
        private ChangeJournal $journal,
    ) {}

    public function run(string $id): void
    {
        $guard = $this->environment->guard();
        $provider = $this->config->get('auth.guards.'.$guard.'.provider');
        $name = $this->config->get('access-control.administrator_role');
        if (! is_string($provider) || $provider === '' || ! is_string($name)) {
            throw new LogicException('access-control::access.invalid_configuration');
        }
        $name = RoleStore::name($name);

        $target = $id === '' ? null : $this->auth->createUserProvider($provider)?->retrieveById($id);
        if ($target === null || (string) $target->getAuthIdentifier() !== $id) {
            throw new InvalidArgumentException('access-control::access.invalid_target');
        }
        if (! $this->container->bound(AuditRecorder::class)) {
            throw new LogicException('access-control::access.audit_required');
        }

        $connection = (new Role)->getConnection();
        $actor = new ActorReference('cli', 'platform:access:bootstrap');
        $connection->transaction(function () use ($connection, $target, $name, $guard, $actor): void {
            $account = $this->targets->fresh($target, lock: true);
            $this->sync->sync();
            $role = $this->journal->run($connection, fn (): ?ChangePlan => $this->createRole($name, $guard), $actor)
                ?? $this->roles->query()->where('name', $name)->lockForUpdate()->firstOrFail();

            $keys = [];
            foreach ($this->contributor->permissions() as $definition) {
                /** @var PermissionDefinition $definition */
                $keys[] = $definition->abilityKey;
            }
            $this->journal->run($connection, fn (): ChangePlan => $this->grants->plan($role, 'role', GrantChange::Assign, $keys), $actor);
            $this->journal->run($connection, fn (): ChangePlan => $this->assignRole($account, $role), $actor);
        });
    }

    private function createRole(string $name, string $guard): ?ChangePlan
    {
        if ($this->roles->query()->where('name', $name)->lockForUpdate()->first() !== null) {
            return null;
        }

        return new ChangePlan('access-control.role.create', 'role.created', 'role', null, [], ['name' => $name], static function () use ($name, $guard): ChangeResult {
            $role = Role::query()->create(['name' => $name, 'guard_name' => $guard]);
            if (! $role->exists) {
                throw new LogicException('access-control::access.change_not_persisted');
            }

            return new ChangeResult((string) $role->getKey(), ['name' => $role->name], $role);
        });
    }

    private function assignRole(Model $account, Role $role): ChangePlan
    {
        $roleIds = static fn (): array => $account->roles()->where('guard_name', $role->guard_name)
            ->orderBy('id')->pluck('id')->map(static fn ($id): int => (int) $id)->all();
        $before = $roleIds();
        $after = GrantChange::Assign->apply($before, [(int) $role->getKey()], SORT_NUMERIC);
        $id = (string) $account->getKey();

        return new ChangePlan('access-control.user.roles.assign', 'user.roles-changed', 'user', $id, ['roles' => $before], ['roles' => $after], static function () use ($account, $id, $role, $roleIds): ChangeResult {
            $account->assignRole($role);

            return new ChangeResult($id, ['roles' => $roleIds()]);
        });
    }
}
